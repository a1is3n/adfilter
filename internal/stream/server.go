package stream

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	pb "github.com/a1is3n/adfilter/gen/adfilterv1"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/statepb"
	"github.com/a1is3n/adfilter/internal/store"
)

// NodeAuth düğüm kimliğini doğrular. Şu an token tabanlıdır (TokenAuth);
// ileride mTLS eklendiğinde aynı arayüz istemci sertifikasından kimlik çıkarır.
type NodeAuth interface {
	FromGRPC(ctx context.Context) (store.NodeIdentity, error)
	FromHTTP(r *http.Request) (store.NodeIdentity, error)
}

// TokenAuth, "Authorization: Bearer <token>" ile düğüm doğrulamasıdır.
type TokenAuth struct{ Store *store.Store }

func bearer(v string) string {
	tok, ok := strings.CutPrefix(v, "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(tok)
}

func (a TokenAuth) FromGRPC(ctx context.Context) (store.NodeIdentity, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	var tok string
	if v := md.Get("authorization"); len(v) > 0 {
		tok = bearer(v[0])
	}
	return a.Store.AuthenticateNode(ctx, tok)
}

func (a TokenAuth) FromHTTP(r *http.Request) (store.NodeIdentity, error) {
	return a.Store.AuthenticateNode(r.Context(), bearer(r.Header.Get("Authorization")))
}

type identityKey struct{}

// errDegraded veritabanı erişilemezken akışlara dönen hatadır.
var errDegraded = status.Error(codes.Unavailable, "veritabanına ulaşılamıyor")

// AuthInterceptor her akışı NodeAuth ile doğrular. degraded (nil olabilir)
// true dönerken yeni akışlar kimlik doğrulamasına girmeden Unavailable ile
// reddedilir (veritabanı erişilemez; bkz. Server.Degraded).
func AuthInterceptor(auth NodeAuth, log *slog.Logger, degraded func() bool) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if degraded != nil && degraded() {
			return errDegraded
		}
		id, err := auth.FromGRPC(ss.Context())
		if err != nil {
			addr := ""
			if p, ok := peer.FromContext(ss.Context()); ok {
				addr = p.Addr.String()
			}
			if errors.Is(err, store.ErrUnauthenticated) {
				log.Warn("düğüm kimlik doğrulaması başarısız", "event", "node_auth_failed", "addr", addr)
				return status.Error(codes.Unauthenticated, "geçersiz veya iptal edilmiş düğüm token'ı")
			}
			log.Error("düğüm kimlik doğrulama hatası", "addr", addr, "err", err)
			return status.Error(codes.Unavailable, "kimlik doğrulanamadı")
		}
		ctx := context.WithValue(ss.Context(), identityKey{}, id)
		return handler(srv, &wrappedStream{ss, ctx})
	}
}

type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedStream) Context() context.Context { return w.ctx }

// Stats test ve izleme için sayaçlardır.
type Stats struct {
	FullSent, DeltaSent, TouchSent, KeepaliveSent atomic.Int64
}

// Server StateService uygulamasıdır.
type Server struct {
	pb.UnimplementedStateServiceServer
	Store *store.Store
	Hub   *Hub
	Log   *slog.Logger

	// Keepalive boş güncellemelerin aralığıdır; düğüm bundan uzun süre mesaj
	// almazsa bağlantıyı yeniler. Recheck token'ın iptal edilip edilmediğinin
	// periyodik denetimidir (NOTIFY kaçırılırsa diye).
	Keepalive time.Duration
	Recheck   time.Duration
	Stats     Stats
	// Degraded true dönerken (PostgreSQL erişilemez) açık akışlar
	// Unavailable ile kapatılır ve yenisi kabul edilmez; düğüm, bağlantı
	// kopmuş gibi oturumlarını korumaya alır (heartbeat'ler kaydedilemediği
	// için aksi hâlde TTL'de düşerdi). Hub.DropAll geçişi anında bildirir;
	// keepalive turunda da denetlenir. nil => hiç.
	Degraded func() bool
}

func (s *Server) degraded() bool { return s.Degraded != nil && s.Degraded() }

// Watch düğüme önce eksiğini, sonra canlı değişiklikleri gönderir.
func (s *Server) Watch(req *pb.WatchRequest, ss grpc.ServerStreamingServer[pb.StateUpdate]) error {
	ctx := ss.Context()
	id, _ := ctx.Value(identityKey{}).(store.NodeIdentity)
	addr := ""
	if p, ok := peer.FromContext(ctx); ok {
		addr, _, _ = net.SplitHostPort(p.Addr.String())
	}
	log := s.Log.With("node", id.Name, "addr", addr, "reported_name", req.NodeName)
	keepalive, recheck := s.Keepalive, s.Recheck
	if keepalive <= 0 {
		keepalive = 30 * time.Second
	}
	if recheck <= 0 {
		recheck = time.Minute
	}

	if s.degraded() {
		return errDegraded
	}
	// Değişiklik okunmadan önce abone olunur ki arada gelen bildirim kaçmasın.
	sb := s.Hub.subscribe(id.TokenID)
	defer s.Hub.unsubscribe(sb)

	send := func(d *state.Delta) error {
		if err := ss.Send(statepb.ToProto(d)); err != nil {
			return err
		}
		return nil
	}

	have := req.HaveVersion
	dropped := func() error {
		log.Warn("veritabanına ulaşılamıyor, akış kapatılıyor (düğüm oturumlarını korur)", "event", "node_stream_dropped",
			"version", have)
		return errDegraded
	}
	d, err := s.Store.Changes(ctx, have)
	if err != nil {
		log.Error("başlangıç durumu okunamadı", "err", err)
		return status.Error(codes.Unavailable, "durum okunamadı")
	}
	if !d.Full {
		// Bağlantı yokken kaçırılan last_seen güncellemeleri
		if d.Touches, err = s.sessionTouches(ctx); err != nil {
			return status.Error(codes.Unavailable, "oturumlar okunamadı")
		}
		s.Stats.DeltaSent.Add(1)
	} else {
		s.Stats.FullSent.Add(1)
	}
	if err := send(d); err != nil {
		return err
	}
	log.Info("düğüm bağlandı", "event", "node_connected", "have_version", have, "version", d.Version, "full", d.Full)
	have = d.Version
	s.Store.TouchNode(ctx, id.TokenID, have, addr)

	ka := time.NewTicker(keepalive)
	defer ka.Stop()
	rc := time.NewTicker(recheck)
	defer rc.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("düğüm bağlantısı kapandı", "event", "node_disconnected", "version", have)
			return nil
		case <-sb.kick:
			log.Warn("token iptal edildi, akış kapatılıyor")
			return status.Error(codes.Unauthenticated, "düğüm token'ı iptal edildi")
		case <-sb.drop:
			return dropped()
		case <-rc.C:
			if ok, err := s.Store.TokenActive(ctx, id.TokenID); err == nil && !ok {
				log.Warn("token iptal edilmiş, akış kapatılıyor")
				return status.Error(codes.Unauthenticated, "düğüm token'ı iptal edildi")
			}
		case <-ka.C:
			if s.degraded() {
				return dropped()
			}
			if err := send(&state.Delta{Version: have}); err != nil {
				return err
			}
			s.Stats.KeepaliveSent.Add(1)
			s.Store.TouchNode(ctx, id.TokenID, have, addr)
		case ts := <-sb.touches:
			if err := send(&state.Delta{Version: have, Touches: ts}); err != nil {
				return err
			}
			s.Stats.TouchSent.Add(1)
		case <-sb.notify:
			d, err := s.Store.Changes(ctx, have)
			if err != nil {
				log.Error("değişiklikler okunamadı", "err", err)
				return status.Error(codes.Unavailable, "durum okunamadı")
			}
			sb.mu.Lock()
			resync := sb.touchResync
			sb.touchResync = false
			sb.mu.Unlock()
			if resync && !d.Full {
				if d.Touches, err = s.sessionTouches(ctx); err != nil {
					return status.Error(codes.Unavailable, "oturumlar okunamadı")
				}
			}
			if d.Version == have && d.Empty() {
				continue
			}
			if err := send(d); err != nil {
				return err
			}
			if d.Full {
				s.Stats.FullSent.Add(1)
			} else {
				s.Stats.DeltaSent.Add(1)
			}
			have = d.Version
		}
	}
}

func (s *Server) sessionTouches(ctx context.Context) ([]state.Touch, error) {
	list, err := s.Store.ListSessions(ctx, time.Now())
	if err != nil {
		return nil, err
	}
	out := make([]state.Touch, 0, len(list))
	for _, se := range list {
		out = append(out, state.Touch{IP: se.IP, LastSeen: se.LastSeen})
	}
	return out, nil
}
