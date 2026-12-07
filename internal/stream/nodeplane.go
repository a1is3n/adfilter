package stream

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"

	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/store"
)

// NodeHTTP düğüm düzleminin HTTP uçlarıdır:
//
//	GET  /v1/categories/{id}/{sha256}  kategori listesi (gzip, kanonik içerik)
//	POST /v1/status                    düğüm durum raporu (nodestatus.Report)
//	GET  /metrics                      Prometheus (token + IP izin listesi)
//	GET  /healthz
type NodeHTTP struct {
	Auth  NodeAuth
	Blobs *blob.Store
	Log   *slog.Logger
	// Metrics, Prometheus uç noktasıdır; nil ise kapalıdır. Erişim
	// denetimi çağıranın sorumluluğundadır (ör. MetricsGuard).
	Metrics http.Handler
	// Status düğüm raporlarının tutulduğu yerdir; nil ise rapor kabul edilmez.
	Status *nodestatus.Registry
}

func (n *NodeHTTP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /v1/categories/{id}/{sha}", n.serveList)
	mux.HandleFunc("POST /v1/status", n.postStatus)
	if n.Metrics != nil {
		mux.Handle("GET /metrics", n.Metrics)
	}
	return mux
}

// node isteği düğüm token'ıyla doğrular; false dönerse cevap yazılmıştır.
func (n *NodeHTTP) node(w http.ResponseWriter, r *http.Request) (store.NodeIdentity, bool) {
	id, err := n.Auth.FromHTTP(r)
	if err != nil {
		code := http.StatusServiceUnavailable
		if errors.Is(err, store.ErrUnauthenticated) {
			code = http.StatusUnauthorized
		}
		http.Error(w, http.StatusText(code), code)
		return id, false
	}
	return id, true
}

func (n *NodeHTTP) postStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := n.node(w, r)
	if !ok {
		return
	}
	if n.Status == nil {
		http.Error(w, "durum raporu kapalı", http.StatusNotFound)
		return
	}
	var rep nodestatus.Report
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&rep); err != nil {
		http.Error(w, "geçersiz rapor", http.StatusBadRequest)
		return
	}
	if len(rep.Emergency) > 10 {
		rep.Emergency = rep.Emergency[len(rep.Emergency)-10:]
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	n.Status.Put(nodestatus.Entry{TokenID: id.TokenID, Name: id.Name, Addr: addr, ReceivedAt: time.Now(), Report: rep})
	w.WriteHeader(http.StatusNoContent)
}

func (n *NodeHTTP) serveList(w http.ResponseWriter, r *http.Request) {
	if _, ok := n.node(w, r); !ok {
		return
	}
	if _, err := strconv.ParseUint(r.PathValue("id"), 10, 32); err != nil {
		http.NotFound(w, r)
		return
	}
	// İçerik özetle adreslendiği için kategori ID'si yalnızca bilgi amaçlıdır;
	// bir liste güncellendikten hemen sonra eski özeti isteyen düğüm de hizmet alır.
	f, err := n.Blobs.OpenCompressed(r.PathValue("sha"))
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) {
			http.NotFound(w, r)
		} else {
			n.Log.Error("liste açılamadı", "err", err)
			http.Error(w, "iç hata", http.StatusInternalServerError)
		}
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	st, _ := f.Stat()
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// Combined, gRPC isteklerini (HTTP/2 + application/grpc) gRPC sunucusuna,
// diğerlerini HTTP uçlarına yönlendirir; ikisi de aynı TLS portunda (8443) çalışır.
func Combined(g *grpc.Server, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			g.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}
