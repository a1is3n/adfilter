// Package nodeclient, DNS düğümünü kontrol düzlemine (adfilter-api) bağlar:
// gRPC durum akışını izler, deltaları modele uygular, eksik kategori
// listelerini indirir, Snapshot'ı derleyip engine.Store'a koyar ve son durumu
// diske yazar. API erişilemezken son snapshot ile çalışmaya devam edilir.
package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	pb "github.com/a1is3n/adfilter/gen/adfilterv1"
	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/statepb"
)

// Config düğüm istemcisi ayarlarıdır.
type Config struct {
	Addr       string // host:port (düğüm düzlemi, ör. filtre.example.internal:8443)
	Token      string
	CAFile     string // boşsa sistem kök sertifikaları
	ServerName string // boşsa Addr'deki host
	StateDir   string
	NodeName   string
	// MaxAge, diskten yüklenen snapshot bundan eskiyse uyarı loglanır.
	MaxAge time.Duration
	// Watchdog, bu süre boyunca mesaj gelmezse bağlantı yenilenir
	// (sunucu varsayılan olarak 30 sn'de bir keepalive gönderir).
	Watchdog time.Duration
	// SessionHold: kontrol düzlemi bağlantısı yokken heartbeat'ler düğüme
	// ulaşmaz ve oturumlar TTL'de düşerdi (kullanıcılar varsayılan politikaya
	// geçerdi). Bağlantı koptuğunda geçerli olan oturumlar bu süre boyunca
	// korunur; bağlantı gelince en fazla HoldGrace daha (heartbeat'ler yeniden
	// kaydedilene kadar) korunur. 0 => varsayılan 8 saat, <0 => kapalı.
	SessionHold time.Duration
	HoldGrace   time.Duration // 0 => 10 dk

	Infof  func(format string, args ...any)
	Warnf  func(format string, args ...any)
	Errorf func(format string, args ...any)

	// OnSnapshot, gerçek bir snapshot (API'den veya diskten) Store'a
	// konduğunda çağrılır. OnConnection kontrol düzlemi bağlantısı kurulduğunda
	// (ilk mesaj alındığında) true, koptuğunda false ile çağrılır.
	OnSnapshot   func(version uint64)
	OnConnection func(connected bool)
	// OnMissingLists her derlemeden sonra yerelde açılamayan liste sayısıyla çağrılır.
	OnMissingLists func(n int)
	// OnSettings her derlemeden sonra güncel ayarlarla çağrılır (ör. Graylog adresi).
	OnSettings func(s state.Settings)
	// Report doluysa düğüm bağlıyken nodestatus.Interval'da bir kontrol
	// düzlemine durum raporu gönderir (POST /v1/status).
	Report func() nodestatus.Report
}

// Client düğüm istemcisidir.
type Client struct {
	cfg      Config
	store    *engine.Store
	lists    *blob.Store
	compiler *state.Compiler
	tls      *tls.Config
	http     *http.Client

	buildMu     sync.Mutex // derleme+Swap'ı sıraya sokar (eski snapshot yenisinin üstüne yazılmasın)
	mu          sync.Mutex
	model       *state.Model // API'den gelen en güncel durum
	builtFor    uint64       // Store'daki snapshot'ın derlendiği model sürümü
	built       *state.Model // Store'daki snapshot'ın derlendiği (etkin) model
	needBuild   bool
	lastPersist time.Time
	persisted   uint64

	ready     chan struct{}
	readyOnce sync.Once
	fallback  bool // Store'da acil durum snapshot'ı var (buildMu ile korunur)

	connected     atomic.Bool
	reportPending atomic.Bool
	reportNow     chan struct{}

	// held, bağlantı koptuğunda geçerli olan oturumlardır (mu ile korunur);
	// heldUntil'e kadar modelde olmasalar da derlemeye eklenir.
	held      map[netip.Addr]policy.Session
	heldUntil time.Time
}

// New istemciyi oluşturur.
func New(cfg Config, st *engine.Store) (*Client, error) {
	if cfg.Addr == "" || cfg.Token == "" || cfg.StateDir == "" {
		return nil, errors.New("api adresi, token ve state_dir gerekli")
	}
	nop := func(string, ...any) {}
	for _, f := range []*func(string, ...any){&cfg.Infof, &cfg.Warnf, &cfg.Errorf} {
		if *f == nil {
			*f = nop
		}
	}
	if cfg.OnSnapshot == nil {
		cfg.OnSnapshot = func(uint64) {}
	}
	if cfg.OnConnection == nil {
		cfg.OnConnection = func(bool) {}
	}
	if cfg.OnMissingLists == nil {
		cfg.OnMissingLists = func(int) {}
	}
	if cfg.OnSettings == nil {
		cfg.OnSettings = func(state.Settings) {}
	}
	if cfg.Watchdog <= 0 {
		cfg.Watchdog = 90 * time.Second
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 24 * time.Hour
	}
	if cfg.SessionHold == 0 {
		cfg.SessionHold = 8 * time.Hour
	}
	if cfg.HoldGrace <= 0 {
		cfg.HoldGrace = 10 * time.Minute
	}
	if cfg.NodeName == "" {
		cfg.NodeName, _ = os.Hostname()
	}
	if err := os.MkdirAll(cfg.StateDir, 0o750); err != nil {
		return nil, err
	}
	lists, err := blob.New(filepath.Join(cfg.StateDir, "lists"))
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: PEM sertifika bulunamadı", cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	c := &Client{
		cfg: cfg, store: st, lists: lists, tls: tc,
		compiler: &state.Compiler{Lists: lists, OnMissing: func(cat, sha string, err error) {
			cfg.Warnf("kategori %s listesi (%s) açılamadı, bu kategori eşleşmiyor: %v", cat, sha[:min(12, len(sha))], err)
		}},
		http:  &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: tc.Clone(), ForceAttemptHTTP2: true}},
		model: state.NewModel(), ready: make(chan struct{}), reportNow: make(chan struct{}, 1),
	}
	return c, nil
}

func (c *Client) statePath() string { return filepath.Join(c.cfg.StateDir, "state.json") }

// Ready ilk snapshot Store'a konduğunda kapanır.
func (c *Client) Ready() <-chan struct{} { return c.ready }

// Version Store'daki snapshot'ın sürümünü döner.
func (c *Client) Version() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.builtFor
}

// UseFallback, henüz hiç gerçek snapshot yoksa fb'yi (acil durum
// yapılandırması) Store'a koyar ve true döner. Kontrol düzleminden ilk gerçek
// snapshot geldiğinde fb kendiliğinden değiştirilir. Gerçek snapshot zaten
// varsa hiçbir şey yapmaz ve false döner.
func (c *Client) UseFallback(fb *engine.Snapshot) bool {
	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	select {
	case <-c.ready:
		return false
	default:
	}
	c.store.Swap(fb)
	c.fallback = true
	return true
}

// InFallback Store'da acil durum snapshot'ı olup olmadığını döner.
func (c *Client) InFallback() bool {
	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	return c.fallback
}

// LoadPersisted diskteki son snapshot'ı yükler. Dosya yoksa (nil, false) döner.
func (c *Client) LoadPersisted() (bool, error) {
	m, savedAt, err := LoadModel(c.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Düğüm kontrol düzlemi yokken yeniden başladıysa: kayıt anında geçerli
	// oturumlar korunur (bağlanınca HoldGrace'e indirilir).
	c.mu.Lock()
	c.startHold(m, savedAt)
	eff := c.withHeld(m, time.Now())
	c.mu.Unlock()
	snap, skipped, err := c.compiler.Build(eff, time.Now())
	if err != nil {
		c.mu.Lock()
		c.held = nil
		c.mu.Unlock()
		return false, fmt.Errorf("diskteki snapshot derlenemedi: %w", err)
	}
	c.warnSkipped(m.Version, skipped)
	c.mu.Lock()
	c.model, c.builtFor, c.persisted, c.built = m, m.Version, m.Version, m
	c.mu.Unlock()
	c.store.Swap(snap)
	c.readyOnce.Do(func() { close(c.ready) })
	c.cfg.OnSnapshot(m.Version)
	c.cfg.OnSettings(m.Settings)
	if age := time.Since(savedAt); age > c.cfg.MaxAge {
		c.cfg.Warnf("diskteki snapshot çok eski (%s, sürüm %d); kontrol düzlemine bağlanılana kadar bununla çalışılıyor",
			age.Round(time.Minute), m.Version)
	} else {
		c.cfg.Infof("diskteki snapshot yüklendi (sürüm %d, %s önce kaydedildi)", m.Version, age.Round(time.Second))
	}
	return true, nil
}

type tokenCreds string

func (t tokenCreds) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(t)}, nil
}
func (tokenCreds) RequireTransportSecurity() bool { return true }

// Run ctx iptal edilene kadar kontrol düzlemine bağlı kalır.
func (c *Client) Run(ctx context.Context) {
	conn, err := grpc.NewClient(c.cfg.Addr,
		grpc.WithTransportCredentials(credentials.NewTLS(c.tls)),
		grpc.WithPerRPCCredentials(tokenCreds(c.cfg.Token)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
	)
	if err != nil {
		c.cfg.Errorf("gRPC istemcisi oluşturulamadı: %v", err)
		return
	}
	defer conn.Close()
	client := pb.NewStateServiceClient(conn)

	// Eksik listeler veya derleme hatası nedeniyle bekleyen modeli periyodik dene.
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.mu.Lock()
				need := c.needBuild
				c.mu.Unlock()
				if need {
					c.rebuild(ctx)
				}
			}
		}
	}()

	if c.cfg.Report != nil {
		go c.reportLoop(ctx)
	}

	backoff := time.Second
	for ctx.Err() == nil {
		gotMsg, err := c.watch(ctx, client)
		if gotMsg {
			c.connected.Store(false)
			c.cfg.OnConnection(false)
			c.mu.Lock()
			n := c.startHold(c.model, time.Now())
			c.mu.Unlock()
			if n > 0 {
				c.cfg.Infof("kontrol düzlemi yokken %d oturum en fazla %s korunuyor (heartbeat'ler düğüme ulaşmıyor)", n, c.cfg.SessionHold)
				c.rebuild(ctx)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if gotMsg {
			backoff = time.Second
		}
		if status.Code(err) == codes.Unauthenticated {
			c.cfg.Errorf("kontrol düzlemi düğüm token'ını reddetti: %v", err)
			backoff = 30 * time.Second
		} else {
			c.cfg.Warnf("kontrol düzlemi bağlantısı koptu (%v); son snapshot ile devam ediliyor, %s sonra tekrar denenecek", err, backoff)
		}
		sleep := backoff/2 + rand.N(backoff/2+1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleep):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// watch tek bir Watch akışını sonuna kadar işler.
func (c *Client) watch(ctx context.Context, client pb.StateServiceClient) (gotMsg bool, err error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.mu.Lock()
	have := c.model.Version
	c.mu.Unlock()
	stream, err := client.Watch(sctx, &pb.WatchRequest{HaveVersion: have, NodeName: c.cfg.NodeName})
	if err != nil {
		return false, err
	}
	// Watchdog: sunucu keepalive gönderir; uzun sessizlik ölü bağlantıdır.
	alive := make(chan struct{}, 1)
	go func() {
		t := time.NewTimer(c.cfg.Watchdog)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-alive:
				t.Reset(c.cfg.Watchdog)
			case <-t.C:
				c.cfg.Warnf("kontrol düzleminden %s boyunca mesaj gelmedi, bağlantı yenileniyor", c.cfg.Watchdog)
				cancel()
				return
			}
		}
	}()
	for {
		u, err := stream.Recv()
		if err != nil {
			return gotMsg, err
		}
		select {
		case alive <- struct{}{}:
		default:
		}
		if !gotMsg {
			c.connected.Store(true)
			c.reportPending.Store(true) // ilk derlemeden sonra
			c.cfg.OnConnection(true)
			c.mu.Lock()
			if c.held != nil {
				c.heldUntil = minTime(c.heldUntil, time.Now().Add(c.cfg.HoldGrace))
			}
			c.mu.Unlock()
		}
		if !gotMsg && u.Full {
			c.cfg.Infof("kontrol düzleminden tam snapshot alındı (sürüm %d)", u.Version)
		} else if !gotMsg {
			c.cfg.Infof("kontrol düzlemine bağlanıldı (sürüm %d -> %d)", have, u.Version)
		}
		gotMsg = true
		if err := c.apply(ctx, u); err != nil {
			return gotMsg, err
		}
	}
}

// apply bir güncellemeyi modele uygular ve Snapshot'ı yeniden derler.
func (c *Client) apply(ctx context.Context, u *pb.StateUpdate) error {
	d, err := statepb.FromProto(u)
	if err != nil {
		// Biçimsel olarak bozuk mesaj: modeli değiştirmeden bağlantıyı yenile
		// (yeniden bağlanınca eksik tekrar istenir).
		return fmt.Errorf("bozuk güncelleme: %w", err)
	}
	c.mu.Lock()
	if !d.Full && d.Version != 0 && d.Version < c.model.Version {
		c.mu.Unlock()
		return fmt.Errorf("sunucu eski sürüm gönderdi (%d < %d)", d.Version, c.model.Version)
	}
	versionChanged := d.Full || d.Version != c.model.Version
	if d.Empty() && !versionChanged {
		current := c.builtFor == c.model.Version
		c.mu.Unlock()
		// Sürüm değişmeden yeniden bağlanıldı: derleme olmayacağı için durum
		// raporu burada tetiklenir.
		if current && c.reportPending.Swap(false) {
			c.signalReport()
		}
		return nil // keepalive
	}
	next := c.model.Clone()
	next.Apply(d)
	c.model = next
	c.needBuild = true
	c.mu.Unlock()
	c.rebuild(ctx)
	return nil
}

// startHold, at anında geçerli olan oturumları korumaya alır ve sayısını
// döner (c.mu tutulurken). Koruma zaten sürüyorsa değiştirilmez.
func (c *Client) startHold(m *state.Model, at time.Time) int {
	if c.cfg.SessionHold < 0 || c.held != nil {
		return 0
	}
	ttl := m.Settings.SessionTTLDuration()
	held := map[netip.Addr]policy.Session{}
	for ip, s := range m.Sessions {
		if s.LastSeen.Add(ttl).After(at) {
			held[ip] = s
		}
	}
	if len(held) == 0 {
		return 0
	}
	c.held, c.heldUntil = held, at.Add(c.cfg.SessionHold)
	return len(held)
}

// withHeld, korunan oturumları heldUntil'e kadar geçerli olacak şekilde
// modele yazar; IP'de korunandan sonra heartbeat almış bir oturum varsa o
// kalır. Değişiklik yoksa m'yi döner (c.mu tutulurken). Koruma süresi
// dolduysa korunanlar bırakılır.
func (c *Client) withHeld(m *state.Model, now time.Time) *state.Model {
	if c.held == nil {
		return m
	}
	if !now.Before(c.heldUntil) {
		c.cfg.Infof("korunan %d oturumun süresi doldu", len(c.held))
		c.held = nil
		return m
	}
	ttl := m.Settings.SessionTTLDuration()
	var out *state.Model
	for ip, s := range c.held {
		if cur, ok := m.Sessions[ip]; ok && cur.LastSeen.After(s.LastSeen) {
			continue // IP'de korunandan yeni (heartbeat'li) oturum var
		}
		if out == nil {
			out = m.Clone()
		}
		s.LastSeen = c.heldUntil.Add(-ttl) // ExpiresAt = heldUntil
		out.Sessions[ip] = s
	}
	if out == nil {
		return m
	}
	return out
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// rebuild güncel modeli derleyip Store'a koyar; gerekirse listeleri indirir.
func (c *Client) rebuild(ctx context.Context) {
	c.buildMu.Lock()
	defer c.buildMu.Unlock()
	c.mu.Lock()
	m := c.model
	withHeld := c.withHeld(m, time.Now())
	c.mu.Unlock()

	// İndirilemeyen bir liste diğer değişiklikleri (oturumlar, kurallar)
	// bekletmez: o kategori için diskte önceki liste varsa o, yoksa boş liste
	// kullanılır ve 10 sn'de bir yeniden denenir.
	eff := m
	partial := false
	if failed := c.fetchLists(ctx, m); len(failed) > 0 {
		eff, partial = m.Clone(), true
		for id, err := range failed {
			cat := m.Categories[id]
			prev, ok := state.CategoryMeta{}, false
			if c.built != nil {
				prev, ok = c.built.Categories[id]
			}
			if ok && prev.SHA256 != "" && c.lists.Has(prev.SHA256) {
				cat.SHA256, cat.Count = prev.SHA256, prev.Count
				eff.Categories[id] = cat
				c.cfg.Warnf("kategori %s listesi indirilemedi (%v); önceki liste kullanılıyor, yeniden denenecek", cat.Name, err)
			} else {
				c.cfg.Errorf("kategori %s listesi indirilemedi ve yerelde yok (%v); bu kategori şimdilik eşleşmiyor, yeniden denenecek", cat.Name, err)
			}
		}
	}
	if withHeld != m {
		if eff == m {
			eff = withHeld
		} else {
			eff.Sessions = withHeld.Sessions
		}
	}
	snap, skipped, err := c.compiler.Build(eff, time.Now())
	c.cfg.OnMissingLists(len(c.compiler.Missing()))
	if err != nil {
		c.cfg.Errorf("sürüm %d derlenemedi, önceki snapshot ile devam ediliyor: %v", m.Version, err)
		return
	}
	c.warnSkipped(m.Version, skipped)
	c.store.Swap(snap)
	c.mu.Lock()
	if c.model == m && !partial {
		c.needBuild = false
	}
	c.builtFor, c.built = m.Version, eff
	persist := m.Version != c.persisted || time.Since(c.lastPersist) > time.Minute
	c.mu.Unlock()
	// Ready, Version() güncellendikten sonra kapanır.
	c.readyOnce.Do(func() { close(c.ready) })
	if c.fallback {
		c.fallback = false
		c.cfg.Infof("acil durum modundan çıkıldı: kontrol düzleminden sürüm %d uygulandı", m.Version)
	}
	c.cfg.OnSnapshot(m.Version)
	c.cfg.OnSettings(m.Settings)
	if c.reportPending.Swap(false) {
		c.signalReport()
	}

	if persist {
		if err := SaveModel(c.statePath(), m); err != nil {
			c.cfg.Errorf("snapshot diske yazılamadı: %v", err)
		} else {
			c.mu.Lock()
			c.persisted, c.lastPersist = m.Version, time.Now()
			c.mu.Unlock()
			if err := c.saveListIndex(eff); err != nil {
				c.cfg.Warnf("liste dizini yazılamadı: %v", err)
			}
			c.pruneLists(m, eff)
		}
	}
}

// fetchLists yerelde olmayan listeleri indirir; indirilemeyenleri döner.
func (c *Client) fetchLists(ctx context.Context, m *state.Model) map[uint32]error {
	var failed map[uint32]error
	for id, cat := range m.Categories {
		if cat.SHA256 == "" || c.lists.Has(cat.SHA256) {
			continue
		}
		if err := c.download(ctx, cat); err != nil {
			if failed == nil {
				failed = map[uint32]error{}
			}
			failed[id] = err
			continue
		}
		c.cfg.Infof("kategori listesi indirildi: %s (%d domain)", cat.Name, cat.Count)
	}
	return failed
}

func (c *Client) download(ctx context.Context, cat state.CategoryMeta) error {
	if !blob.ValidSHA(cat.SHA256) {
		return fmt.Errorf("geçersiz özet %q", cat.SHA256)
	}
	url := fmt.Sprintf("https://%s/v1/categories/%d/%s", c.cfg.Addr, cat.ID, cat.SHA256)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return c.lists.PutCompressed(cat.SHA256, resp.Body)
}

func (c *Client) pruneLists(models ...*state.Model) {
	keep := map[string]bool{}
	for _, m := range models {
		for _, cat := range m.Categories {
			keep[cat.SHA256] = true
		}
	}
	c.lists.Prune(keep, 0)
}

// warnSkipped derleyicinin atladığı geçersiz kural ve oturumları loglar (en
// fazla 10 tanesi ayrıntılı). Kalan kayıtlar uygulanmıştır; uyarıyı API'nin
// denetimi üretir.
func (c *Client) warnSkipped(version uint64, skipped []state.Skipped) {
	if len(skipped) == 0 {
		return
	}
	const show = 10
	msgs := make([]string, 0, min(len(skipped), show))
	for _, s := range skipped[:min(len(skipped), show)] {
		msgs = append(msgs, s.Error())
	}
	more := ""
	if len(skipped) > show {
		more = fmt.Sprintf(" (+%d)", len(skipped)-show)
	}
	c.cfg.Warnf("sürüm %d: %d geçersiz kayıt atlandı, kalanlar uygulandı: %s%s", version, len(skipped),
		strings.Join(msgs, "; "), more)
}
