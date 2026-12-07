package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

// listServer kaynakları taklit eder: /ut1/<kat>.tar.gz ve /plain/<ad>.txt.
// İçerik değiştirilebilir; ETag içerik özetidir ve If-None-Match'e 304 döner.
type listServer struct {
	*httptest.Server
	mu       sync.Mutex
	content  map[string]string // yol -> domain listesi (düz metin)
	status   map[string]int
	requests atomic.Int32
	cond     atomic.Int32 // koşullu istek sayısı
}

func newListServer(t *testing.T) *listServer {
	ls := &listServer{content: map[string]string{}, status: map[string]int{}}
	ls.Server = httptest.NewServer(http.HandlerFunc(ls.serve))
	t.Cleanup(ls.Close)
	return ls
}

func (ls *listServer) set(path, content string) {
	ls.mu.Lock()
	ls.content[path] = content
	ls.mu.Unlock()
}

func (ls *listServer) serve(w http.ResponseWriter, r *http.Request) {
	ls.requests.Add(1)
	ls.mu.Lock()
	body, ok := ls.content[r.URL.Path]
	code := ls.status[r.URL.Path]
	ls.mu.Unlock()
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	etag := fmt.Sprintf(`"%x"`, len(body)*31+int(body[0]))
	if r.Header.Get("If-None-Match") != "" {
		ls.cond.Add(1)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("ETag", etag)
	if strings.HasSuffix(r.URL.Path, ".tar.gz") {
		cat := strings.TrimSuffix(filepath.Base(r.URL.Path), ".tar.gz")
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for _, f := range []struct{ name, data string }{
			{cat + "/usage", "black\n"},
			{cat + "/urls", "ornek.example/yol\n"},
			{cat + "/domains", body},
		} {
			tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg})
			io.WriteString(tw, f.data)
		}
		tw.Close()
		zw.Close()
		w.Header().Set("Content-Type", "application/x-gzip")
		w.Write(buf.Bytes())
		return
	}
	io.WriteString(w, body)
}

type env struct {
	t     *testing.T
	st    *store.Store
	blobs *blob.Store
	u     *Updater
	ls    *listServer
	reg   *prometheus.Registry
	now   time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st := store.New(testdb.New(t))
	blobs, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	u, err := New(Config{Tick: time.Hour, AllowInsecure: true}, st, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)), reg)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, blobs: blobs, u: u, ls: newListServer(t), reg: reg, now: time.Now()}
	u.now = func() time.Time { return e.now }
	// Migration'daki varsayılan kaynaklar internete gitmesin.
	srcs, _ := st.ListSources(context.Background())
	off := false
	for _, s := range srcs {
		if _, err := st.UpdateSource(context.Background(), store.Actor{Name: "test"}, s.ID, store.SourceInput{Enabled: &off}, 0); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) source(kind, cat, path string, interval int) *store.Source {
	e.t.Helper()
	s, err := e.st.CreateSource(context.Background(), store.Actor{Name: "test"},
		store.SourceInput{Kind: kind, Category: cat, URL: e.ls.URL + path, IntervalSeconds: interval})
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) get(id uint32) *store.Source {
	e.t.Helper()
	s, err := e.st.GetSource(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) result(cat, result string) float64 {
	return testutil.ToFloat64(e.u.mUpdates.WithLabelValues(cat, result))
}

func domains(n int, prefix string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%s%d.example\n", prefix, i)
	}
	return b.String()
}

func TestUT1AndSchedule(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ls.set("/ut1/forums.tar.gz", "# yorum\nforum.example\nwww.Forum2.example\n\nforum.example\n")
	s := e.source(store.SourceUT1, "forums", "/ut1/forums.tar.gz", 3600)
	if s.Category != "forums" || s.Status != "new" {
		t.Fatalf("kaynak: %+v", s)
	}

	e.u.RunOnce(ctx)
	s = e.get(s.ID)
	if s.Status != "ok" || s.DomainCount != 2 || s.SHA256 == "" || s.LastSuccessAt == nil || e.result("forums", ResultUpdated) != 1 {
		t.Fatalf("ilk güncelleme: %+v", s)
	}
	if !e.blobs.Has(s.SHA256) {
		t.Fatal("liste blob deposunda olmalı")
	}
	rc, _ := e.blobs.OpenList(s.SHA256)
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "forum.example\nwww.forum2.example\n" {
		t.Errorf("kanonik liste: %q", b)
	}

	// Aralık dolmadan tekrar denenmez.
	before := e.ls.requests.Load()
	e.now = e.now.Add(30 * time.Minute)
	e.u.RunOnce(ctx)
	if e.ls.requests.Load() != before {
		t.Error("aralık dolmadan indirilmemeli")
	}
	// Aralık dolunca koşullu istek: 304.
	e.now = e.now.Add(31 * time.Minute)
	e.u.RunOnce(ctx)
	if e.ls.cond.Load() != 1 || e.result("forums", ResultNotModified) != 1 || e.get(s.ID).Status != "ok" {
		t.Errorf("koşullu istek: cond %d, not_modified %v", e.ls.cond.Load(), e.result("forums", ResultNotModified))
	}
	// İçerik değişince uygulanır; sürüm artar (düğümlere gider).
	v1, _ := e.st.Version(ctx)
	e.ls.set("/ut1/forums.tar.gz", "forum.example\nwww.forum2.example\nyeni.example\n")
	e.now = e.now.Add(time.Hour)
	e.u.RunOnce(ctx)
	v2, _ := e.st.Version(ctx)
	if s := e.get(s.ID); s.DomainCount != 3 || v2 <= v1 {
		t.Errorf("güncelleme: %+v, sürüm %d -> %d", s, v1, v2)
	}
	// "Şimdi güncelle": aralığı beklemez.
	e.st.RequestSourceRefresh(ctx, s.ID)
	before = e.ls.requests.Load()
	e.u.RunOnce(ctx)
	if e.ls.requests.Load() != before+1 {
		t.Error("yenileme isteği hemen işlenmeli")
	}
	if got := testutil.ToFloat64(e.u.mDomains.WithLabelValues("forums")); got != 3 {
		t.Errorf("adfilter_list_domains = %v", got)
	}
}

func TestRejectAndPending(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ls.set("/plain/pro.txt", domains(100, "a"))
	s := e.source(store.SourceHagezi, "hagezi-test", "/plain/pro.txt", 900)
	e.u.RunOnce(ctx)
	first := e.get(s.ID)
	if first.DomainCount != 100 {
		t.Fatalf("ilk liste: %+v", first)
	}
	next := func(content string) *store.Source {
		e.ls.set("/plain/pro.txt", content)
		e.now = e.now.Add(time.Hour)
		e.u.RunOnce(ctx)
		return e.get(s.ID)
	}

	// Boş ve bozuk liste reddedilir; eski liste kalır, 30 dk sonra yeniden denenir.
	if s := next("# yalnızca yorum\n\n"); s.Status != "error" || s.SHA256 != first.SHA256 || !strings.Contains(s.LastError, "boş") {
		t.Errorf("boş liste: %+v", s)
	}
	e.ls.mu.Lock()
	e.ls.status["/plain/pro.txt"] = 500
	e.ls.mu.Unlock()
	if s := next(domains(100, "a")); s.Status != "error" || s.SHA256 != first.SHA256 || !strings.Contains(s.LastError, "500") {
		t.Errorf("HTTP 500: %+v", s)
	}
	e.ls.mu.Lock()
	delete(e.ls.status, "/plain/pro.txt")
	e.ls.mu.Unlock()
	if e.result("hagezi-test", ResultRejected) != 1 || e.result("hagezi-test", ResultError) != 1 {
		t.Errorf("metrikler: rejected %v error %v", e.result("hagezi-test", ResultRejected), e.result("hagezi-test", ResultError))
	}

	// %50'den fazla düşüş: uygulanmaz, onay bekler.
	s2 := next(domains(40, "b"))
	if s2.Status != "pending" || s2.SHA256 != first.SHA256 || s2.PendingCount != 40 || s2.PendingSHA == "" ||
		!strings.Contains(s2.PendingReason, "100 -> 40") {
		t.Fatalf("bekleyen: %+v", s2)
	}
	if testutil.ToFloat64(e.u.mPending.WithLabelValues("hagezi-test")) != 1 {
		t.Error("adfilter_list_pending 1 olmalı")
	}
	// Elle onay ("yine de uygula").
	a := store.Actor{Name: "yonetici", RemoteAddr: "10.0.0.9"}
	got, err := e.u.Approve(ctx, a, s.ID)
	if err != nil || got.Status != "ok" || got.DomainCount != 40 || got.SHA256 != s2.PendingSHA || got.PendingSHA != "" {
		t.Fatalf("onay: %+v %v", got, err)
	}
	audits, _ := e.st.ListAudit(ctx, 0, 10)
	found := false
	for _, x := range audits {
		if x.Action == "approve_list" && x.Actor == "yonetici" && strings.Contains(string(x.After), `"new_count": 40`) {
			found = true
		}
	}
	if !found {
		t.Errorf("onay audit'te yok: %+v", audits)
	}
	if _, err := e.u.Approve(ctx, a, s.ID); err != ErrNotPending {
		t.Errorf("tekrar onay: %v", err)
	}
	// Tam yarı (20 / 40) düşüş değil sayılır ve uygulanır.
	if s := next(domains(20, "c")); s.Status != "ok" || s.DomainCount != 20 {
		t.Errorf("yarıya düşüş uygulanmalı: %+v", s)
	}
}

// Liste dosyası kaybolursa kaynak hemen, koşulsuz yeniden indirilir.
func TestMissingBlobRedownload(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ls.set("/plain/x.txt", domains(10, "x"))
	s := e.source(store.SourceURL, "ozel", "/plain/x.txt", 86400)
	e.u.RunOnce(ctx)
	s = e.get(s.ID)
	if err := os.Remove(filepath.Join(e.blobs.Dir, s.SHA256+".gz")); err != nil {
		t.Fatal(err)
	}
	cond := e.ls.cond.Load()
	e.now = e.now.Add(time.Minute) // aralık dolmadı
	e.u.RunOnce(ctx)
	if !e.blobs.Has(s.SHA256) || e.ls.cond.Load() != cond || e.result("ozel", ResultUnchanged) != 1 {
		t.Errorf("kayıp liste yeniden indirilmeli (koşulsuz): has %v cond %d", e.blobs.Has(s.SHA256), e.ls.cond.Load())
	}
}

func TestProxyAndLimits(t *testing.T) {
	if _, err := New(Config{Proxy: "ftp://x"}, nil, nil, nil, nil); err == nil {
		t.Error("geçersiz proxy kabul edilmemeli")
	}
	// Proxy ayarlıysa istekler proxy'ye gider.
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		io.WriteString(w, "proxy.example\n")
	}))
	defer proxy.Close()
	e := newEnv(t)
	u, err := New(Config{Proxy: proxy.URL, MaxBytes: 1 << 20, AllowInsecure: true}, e.st, e.blobs, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := e.source(store.SourceURL, "proxyli", "/plain/yok.txt", 86400)
	u.RunOnce(context.Background())
	if s = e.get(s.ID); proxied.Load() != 1 || s.DomainCount != 1 {
		t.Errorf("proxy: %d istek, %+v", proxied.Load(), s)
	}

	// Üst sınırı aşan liste reddedilir.
	e.ls.set("/plain/buyuk.txt", domains(1000, "buyuk-domain-adi-"))
	small, _ := New(Config{MaxBytes: 1000, AllowInsecure: true}, e.st, e.blobs, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	big := e.source(store.SourceURL, "buyuk", "/plain/buyuk.txt", 86400)
	small.RunOnce(context.Background())
	if b := e.get(big.ID); b.Status != "error" || !strings.Contains(b.LastError, "üst sınır") {
		t.Errorf("üst sınır: %+v", b)
	}
}

// Varsayılan (AllowInsecure kapalı): http:// kaynaklar ve özel/yerel adrese
// çözülen hedefler reddedilir; panelden kaynak adresi girebilen yönetici API
// konteynerinden iç servislere istek yaptıramaz (SSRF).
func TestInsecureSourcesRejectedByDefault(t *testing.T) {
	e := newEnv(t)
	safe, err := New(Config{MaxBytes: 1 << 20}, e.st, e.blobs, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := e.source(store.SourceURL, "duz-http", "/plain/yok.txt", 86400) // http://127.0.0.1
	safe.RunOnce(context.Background())
	if s = e.get(s.ID); s.Status != "error" || !strings.Contains(s.LastError, "http://") {
		t.Errorf("http kaynak reddedilmeli: %+v", s)
	}
	for _, addr := range []string{"127.0.0.1:443", "10.1.2.3:443", "[::1]:443", "169.254.169.254:80", "[fe80::1]:443"} {
		if checkPublic(addr) == nil {
			t.Errorf("%s özel/yerel adres reddedilmeli", addr)
		}
	}
	if err := checkPublic("1.1.1.1:443"); err != nil {
		t.Errorf("internet adresi: %v", err)
	}
}

// Denetim bağlantı başınadır: ortamda proxy tanımlı olsa da doğrudan giden
// (loopback, NO_PROXY) bağlantının adresi denetlenir; yalnızca proxy'nin
// kendisine giden bağlantı serbesttir.
func TestDialGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	g := newDialGuard(false)
	ctx := context.Background()
	if c, err := g.DialContext(ctx, "tcp", ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("yerel adrese doğrudan bağlantı reddedilmeli")
	} else if !strings.Contains(err.Error(), "özel/yerel") {
		t.Fatalf("beklenmeyen hata: %v", err)
	}
	// Proxy başka bir adresteyken hedef hâlâ denetlenir (NO_PROXY / loopback atlaması).
	pick := g.wrapProxy(func(*http.Request) (*url.URL, error) { return url.Parse("http://proxy.example:3128") })
	req, _ := http.NewRequest("GET", "https://liste.example/x", nil)
	if u, err := pick(req); err != nil || u == nil {
		t.Fatal(u, err)
	}
	if c, err := g.DialContext(ctx, "tcp", ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("proxy tanımlıyken de doğrudan yerel bağlantı reddedilmeli")
	}
	// Proxy'nin kendisi özel ağda olabilir.
	pu, _ := url.Parse("http://" + ln.Addr().String())
	g.allowProxy(pu)
	c, err := g.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("proxy adresine bağlantı serbest olmalı: %v", err)
	}
	c.Close()
	// allow_insecure: denetim yok.
	if c, err := newDialGuard(true).DialContext(ctx, "tcp", ln.Addr().String()); err != nil {
		t.Fatalf("allow_insecure ile yerel bağlantı: %v", err)
	} else {
		c.Close()
	}
}

func TestRedirectLimits(t *testing.T) {
	u, err := New(Config{Tick: time.Hour}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	req := func(raw string) *http.Request {
		r, _ := http.NewRequest("GET", raw, nil)
		return r
	}
	check := u.http.CheckRedirect
	if err := check(req("https://b.example/x"), []*http.Request{req("https://a.example/x")}); err != nil {
		t.Errorf("https yönlendirmesi izinli olmalı: %v", err)
	}
	if err := check(req("http://b.example/x"), []*http.Request{req("https://a.example/x")}); err == nil {
		t.Error("https dışına yönlendirme reddedilmeli")
	}
	via := []*http.Request{req("https://a.example/1"), req("https://a.example/2"), req("https://a.example/3")}
	if err := check(req("https://b.example/x"), via); err == nil {
		t.Error("üçten fazla yönlendirme reddedilmeli")
	}
	if got := redactURL("https://kullanici:parola@ayna.example/l.txt"); strings.Contains(got, "parola") {
		t.Errorf("parola loga yazılmamalı: %s", got)
	}
}
