package heartbeat

import (
	"context"
	"errors"
	"github.com/a1is3n/adfilter/internal/ratelimit"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/a1is3n/adfilter/internal/identity"
	"github.com/a1is3n/adfilter/internal/krb"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
)

// fakeAuth "Authorization: Negotiate <kullanıcı>" başlığını kabul eder;
// "Negotiate bad" başarısız bir Kerberos denemesidir.
type fakeAuth struct{}

func (fakeAuth) Authenticate(r *http.Request, _ netip.Addr) (krb.Principal, error) {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Negotiate ")
	switch {
	case !ok:
		return krb.Principal{}, krb.ErrNoToken
	case v == "bad":
		return krb.Principal{}, &krb.AuthError{Reason: "decrypt", Err: errors.New("çözülemedi")}
	}
	return krb.Principal{User: v, Realm: "EXAMPLE.INTERNAL"}, nil
}

type fakeIDs struct{}

func (fakeIDs) Lookup(_ context.Context, u string) (identity.Identity, error) {
	switch u {
	case "ahmet":
		return identity.Identity{Username: "ahmet", SID: "S-1-5-21-1-2-3-1104",
			Groups: []policy.Group{{SID: "S-1-5-21-1-2-3-1106", Name: "Muhasebe"}}}, nil
	case "veli":
		return identity.Identity{Username: "veli", SID: "S-1-5-21-1-2-3-1105"}, nil
	case "eski":
		return identity.Identity{}, identity.ErrDisabled
	}
	return identity.Identity{}, identity.ErrUnknownUser
}

type fakeSessions struct {
	mu   sync.Mutex
	m    map[netip.Addr]policy.Session
	ups  int
	fail bool
}

func (f *fakeSessions) UpsertSession(_ context.Context, s policy.Session, src string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return false, errors.New("db yok")
	}
	f.ups++
	old, ok := f.m[s.IP]
	f.m[s.IP] = s
	return !ok || old.Username != s.Username, nil
}

func (f *fakeSessions) DeleteOwnSession(_ context.Context, ip netip.Addr, user, sid, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.m[ip]
	if !ok {
		return store.ErrNotFound
	}
	if !store.SameUser(cur.UserSID, cur.Username, sid, user) {
		return store.ErrNotOwner
	}
	delete(f.m, ip)
	return nil
}

// fakePolicies: 10.0.9.0/24 çok kullanıcılı; oturumlu kullanıcıya "Personel".
type fakePolicies struct{}

func (fakePolicies) Effective(_ context.Context, ip netip.Addr, s *policy.Session) (policy.Decision, string, error) {
	if netip.MustParsePrefix("10.0.9.0/24").Contains(ip) {
		return policy.Decision{PolicyID: 1, Shared: true}, "Sunucular", nil
	}
	if s != nil {
		return policy.Decision{PolicyID: 2}, "Personel", nil
	}
	return policy.Decision{PolicyID: 1}, "Varsayılan", nil
}

type fakeToucher struct {
	mu sync.Mutex
	ts []state.Touch
}

func (f *fakeToucher) PublishTouches(_ context.Context, ts []state.Touch) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ts = append(f.ts, ts...)
	return nil
}

type harness struct {
	h   *Handler
	mux *http.ServeMux
	s   *fakeSessions
	tc  *fakeToucher
	now time.Time
}

func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	x := &harness{s: &fakeSessions{m: map[netip.Addr]policy.Session{}}, tc: &fakeToucher{},
		now: time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)}
	x.h = New(cfg, fakeAuth{}, fakeIDs{}, x.s, fakePolicies{}, x.tc,
		slog.New(slog.NewTextHandler(io.Discard, nil)), prometheus.NewRegistry())
	x.h.now = func() time.Time { return x.now }
	x.mux = http.NewServeMux()
	x.h.Register(x.mux)
	return x
}

func (x *harness) do(method, path, remote, auth string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = remote
	if auth != "" {
		r.Header.Set("Authorization", "Negotiate "+auth)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	x.mux.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, w *httptest.ResponseRecorder, code int, body string) {
	t.Helper()
	if w.Code != code || !strings.Contains(w.Body.String(), body) {
		t.Fatalf("beklenen %d %q, gelen %d %q", code, body, w.Code, w.Body.String())
	}
}

func TestHeartbeatFlow(t *testing.T) {
	x := newHarness(t, Config{})

	// curl --negotiate önce başlıksız gelir: 401 + Negotiate.
	w := x.do("GET", "/api/heartbeat", "10.0.0.5:5000", "")
	expect(t, w, 401, "kimlik doğrulama gerekli")
	if w.Header().Get("WWW-Authenticate") != "Negotiate" {
		t.Fatalf("WWW-Authenticate: %q", w.Header().Get("WWW-Authenticate"))
	}

	// Kullanıcı ve IP isteğin içeriğinden alınmaz: X-Forwarded-For ve sorgu
	// parametreleri yok sayılır.
	w = x.do("GET", "/api/heartbeat?user=veli&ip=10.0.0.99", "10.0.0.5:5000", "ahmet", "X-Forwarded-For", "10.0.0.99")
	expect(t, w, 200, "ok ahmet 10.0.0.5 Personel")
	s, ok := x.s.m[netip.MustParseAddr("10.0.0.5")]
	if !ok || s.Username != "ahmet" || s.UserSID != "S-1-5-21-1-2-3-1104" || len(s.Groups) != 1 || !s.LastSeen.Equal(x.now) {
		t.Fatalf("oturum: %+v", s)
	}
	if len(x.s.m) != 1 {
		t.Fatalf("beklenmeyen oturumlar: %v", x.s.m)
	}

	// Aynı kullanıcı tekrar: oturum değişmedi, last_seen toplu yayınlanır.
	x.now = x.now.Add(5 * time.Minute)
	expect(t, x.do("POST", "/api/heartbeat", "[::ffff:10.0.0.5]:5000", "ahmet"), 200, "ok ahmet 10.0.0.5")
	x.h.flush(context.Background())
	if len(x.tc.ts) != 1 || x.tc.ts[0].IP != netip.MustParseAddr("10.0.0.5") || !x.tc.ts[0].LastSeen.Equal(x.now) {
		t.Fatalf("touch: %+v", x.tc.ts)
	}
	x.h.flush(context.Background())
	if len(x.tc.ts) != 1 {
		t.Fatal("boş flush yayın yapmamalı")
	}

	// Aynı IP'de başka kullanıcı eski kaydı ezer.
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.5:6000", "veli"), 200, "ok veli 10.0.0.5")
	if x.s.m[netip.MustParseAddr("10.0.0.5")].Username != "veli" {
		t.Fatal("oturum ezilmedi")
	}
}

func TestHeartbeatRejections(t *testing.T) {
	x := newHarness(t, Config{})
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.6:1", "PC01$"), 403, "makine hesapları")
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.6:1", "yok"), 403, "dizinde yok")
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.6:1", "eski"), 403, "devre dışı")
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.6:1", "ahmet", "Origin", "https://kotu.example"), 403, "tarayıcı")
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.6:1", "ahmet", "Sec-Fetch-Site", "cross-site"), 403, "tarayıcı")
	if len(x.s.m) != 0 {
		t.Fatalf("reddedilen isteklerde oturum açıldı: %v", x.s.m)
	}
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.6:1", "ahmet", "Sec-Fetch-Site", "none"), 200, "ok ahmet")

	x.s.fail = true
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.7:1", "ahmet"), 500, "oturum kaydedilemedi")
}

func TestHeartbeatSharedIP(t *testing.T) {
	x := newHarness(t, Config{})
	expect(t, x.do("GET", "/api/heartbeat", "10.0.9.20:1", "ahmet"), 200, "ok ahmet 10.0.9.20 Sunucular (çok kullanıcılı IP")
	if x.s.ups != 0 {
		t.Fatal("çok kullanıcılı IP'de oturum kaydedilmemeli")
	}
}

func TestHeartbeatRateLimit(t *testing.T) {
	x := newHarness(t, Config{RateLimit: 30})
	for i := range 30 {
		if w := x.do("GET", "/api/heartbeat", "10.0.0.8:1", "ahmet"); w.Code != 200 {
			t.Fatalf("istek %d: %d", i, w.Code)
		}
	}
	w := x.do("GET", "/api/heartbeat", "10.0.0.8:1", "ahmet")
	expect(t, w, 429, "çok fazla istek")
	if w.Header().Get("Retry-After") == "" {
		t.Error("Retry-After yok")
	}
	// Başka IP etkilenmez; zaman geçince hak geri gelir.
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.9:1", "ahmet"), 200, "ok")
	x.now = x.now.Add(2 * time.Second)
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.8:1", "ahmet"), 200, "ok")
	if n := testutil.ToFloat64(x.h.mResults.WithLabelValues("heartbeat", "rate_limited")); n != 1 {
		t.Errorf("rate_limited metriği %v", n)
	}
}

func TestHeartbeatAuthFailureLimit(t *testing.T) {
	x := newHarness(t, Config{FailureLimit: 3, FailureWindow: 3 * time.Minute})
	for range 3 {
		expect(t, x.do("GET", "/api/heartbeat", "10.0.0.10:1", "bad"), 401, "kimlik doğrulanamadı")
	}
	// Sınır aşıldı: geçerli token bile reddedilir, Kerberos'a hiç bakılmaz.
	w := x.do("GET", "/api/heartbeat", "10.0.0.10:1", "ahmet")
	expect(t, w, 429, "başarısız kimlik doğrulama")
	if w.Header().Get("Retry-After") == "" {
		t.Error("Retry-After yok")
	}
	// Başka IP etkilenmez.
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.11:1", "ahmet"), 200, "ok")
	// Başarısız denemeler yalnızca başarısız Kerberos'ta sayılır, başlıksız
	// ilk istek sayılmaz.
	for range 5 {
		expect(t, x.do("GET", "/api/heartbeat", "10.0.0.11:1", ""), 401, "gerekli")
	}
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.11:1", "ahmet"), 200, "ok")
	// Pencere/limit kadar süre sonra bir hak geri gelir.
	x.now = x.now.Add(61 * time.Second)
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.10:1", "ahmet"), 200, "ok")
	if n := testutil.ToFloat64(x.h.mFailures.WithLabelValues("decrypt")); n != 3 {
		t.Errorf("auth_failures metriği %v", n)
	}
	if n := testutil.ToFloat64(x.h.mResults.WithLabelValues("heartbeat", "auth_blocked")); n != 1 {
		t.Errorf("auth_blocked metriği %v", n)
	}
}

func TestLogoff(t *testing.T) {
	x := newHarness(t, Config{})
	expect(t, x.do("POST", "/api/logoff", "10.0.0.5:1", "ahmet"), 404, "oturum yok")
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.5:1", "ahmet"), 200, "ok ahmet")
	expect(t, x.do("GET", "/api/heartbeat", "10.0.0.5:1", "ahmet"), 200, "ok ahmet") // touch kuyruğa girer

	// Başka kullanıcı aynı IP'den (ör. RDS'te) bu oturumu kapatamaz.
	expect(t, x.do("POST", "/api/logoff", "10.0.0.5:1", "veli"), 403, "başka bir kullanıcıya ait")
	expect(t, x.do("GET", "/api/logoff", "10.0.0.5:1", "ahmet"), 405, "")
	expect(t, x.do("POST", "/api/logoff", "10.0.0.5:1", "PC01$"), 403, "makine")
	expect(t, x.do("POST", "/api/logoff", "10.0.0.5:1", "ahmet", "Origin", "https://x"), 403, "tarayıcı")
	if _, ok := x.s.m[netip.MustParseAddr("10.0.0.5")]; !ok {
		t.Fatal("oturum silinmemeliydi")
	}
	expect(t, x.do("POST", "/api/logoff", "10.0.0.5:1", "ahmet"), 200, "ok logoff ahmet 10.0.0.5")
	if len(x.s.m) != 0 {
		t.Fatal("oturum silinmedi")
	}
	x.h.flush(context.Background())
	if len(x.tc.ts) != 0 {
		t.Fatalf("kapatılan oturum için touch yayınlanmamalı: %+v", x.tc.ts)
	}
}

func TestDisabledKerberos(t *testing.T) {
	h := New(Config{}, nil, nil, &fakeSessions{}, fakePolicies{}, &fakeToucher{},
		slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	mux := http.NewServeMux()
	h.Register(mux)
	r := httptest.NewRequest("GET", "/api/heartbeat", nil)
	r.RemoteAddr = "10.0.0.1:1"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	expect(t, w, 503, "Kerberos yapılandırılmamış")
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32"), netip.MustParsePrefix("10.0.1.0/24")}
	cases := []struct {
		remote string
		xff    []string
		want   string
		ok     bool
	}{
		{"10.0.0.5:1", []string{"1.2.3.4"}, "10.0.0.5", true}, // güvenilmeyen kaynak: XFF yok sayılır
		{"[::ffff:10.0.0.5]:1", nil, "10.0.0.5", true},
		{"10.0.0.2:1", nil, "10.0.0.2", true},
		{"10.0.0.2:1", []string{"10.0.3.7"}, "10.0.3.7", true},
		// İstemcinin eklediği sahte girdi solda kalır; sağdan ilk güvenilmeyen alınır.
		{"10.0.0.2:1", []string{"6.6.6.6, 10.0.3.7"}, "10.0.3.7", true},
		{"10.0.0.2:1", []string{"6.6.6.6", "10.0.3.7, 10.0.1.9"}, "10.0.3.7", true},
		{"10.0.0.2:1", []string{"10.0.1.9"}, "10.0.1.9", true}, // hepsi güvenilir: en soldaki
		{"10.0.0.2:1", []string{"çöp"}, "", false},
		{"bozuk", nil, "", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		got, ok := ClientIP(r, trusted)
		if ok != c.ok || (ok && got.String() != c.want) {
			t.Errorf("%s %v: %v %v, beklenen %s %v", c.remote, c.xff, got, ok, c.want, c.ok)
		}
	}
}

func TestLimiterGC(t *testing.T) {
	l := ratelimit.New(2, time.Minute)
	now := time.Now()
	ip := netip.MustParseAddr("10.0.0.1")
	l.Allow(ip, now)
	l.GC(now.Add(30 * time.Second))
	if l.Size() != 1 {
		t.Fatal("yakın zamanda kullanılan kayıt silinmemeli")
	}
	l.GC(now.Add(5 * time.Minute))
	if l.Size() != 0 {
		t.Fatal("eski kayıt silinmeli")
	}
}

// slowIDs Lookup'ı release kapanana kadar bekletir (soğuk dizin).
type slowIDs struct {
	started chan struct{}
	release chan struct{}
}

func (s slowIDs) Lookup(ctx context.Context, u string) (identity.Identity, error) {
	close(s.started)
	<-s.release
	return fakeIDs{}.Lookup(ctx, u)
}

type ctxSessions struct {
	fakeSessions
	ctxErr chan error
}

func (c *ctxSessions) UpsertSession(ctx context.Context, s policy.Session, src string) (bool, error) {
	c.ctxErr <- ctx.Err()
	return c.fakeSessions.UpsertSession(ctx, s, src)
}

// İstemci cevabı beklemeden bağlantıyı keserse (curl --max-time) kimliği
// doğrulanmış kullanıcının oturumu yine de kaydedilir.
func TestHeartbeatClientGone(t *testing.T) {
	ids := slowIDs{started: make(chan struct{}), release: make(chan struct{})}
	s := &ctxSessions{fakeSessions: fakeSessions{m: map[netip.Addr]policy.Session{}}, ctxErr: make(chan error, 1)}
	var logs strings.Builder
	var mu sync.Mutex
	h := New(Config{}, fakeAuth{}, ids, s, fakePolicies{}, &fakeToucher{},
		slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &mu}, nil)), prometheus.NewRegistry())
	mux := http.NewServeMux()
	h.Register(mux)

	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/heartbeat", nil)
	r.RemoteAddr = "10.0.1.5:5000"
	r.Header.Set("Authorization", "Negotiate ahmet")
	finished := make(chan struct{})
	go func() {
		mux.ServeHTTP(httptest.NewRecorder(), r)
		close(finished)
	}()
	<-ids.started
	cancel() // istemci ayrıldı
	close(ids.release)
	select {
	case err := <-s.ctxErr:
		if err != nil {
			t.Fatalf("oturum kaydı iptal edilmiş context'le çağrıldı: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("oturum kaydedilmedi")
	}
	<-finished
	if got := s.m[netip.MustParseAddr("10.0.1.5")]; got.Username != "ahmet" {
		t.Fatalf("oturum: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "event=heartbeat_slow") || !strings.Contains(logs.String(), "client_gone=true") ||
		!strings.Contains(logs.String(), "lookup=") {
		t.Errorf("ayrılan istemci aşama süreleriyle loglanmalı:\n%s", logs.String())
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
