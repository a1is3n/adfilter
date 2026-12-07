package webauth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/identity"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

type memStore struct {
	mu    sync.Mutex
	s     map[string]store.WebSession
	audit []string
	// son session_end sebebi
	lastReason string
}

func (m *memStore) CreateWebSession(ctx context.Context, ws store.WebSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s[string(ws.IDHash)] = ws
	return nil
}

func (m *memStore) GetWebSession(ctx context.Context, id []byte) (store.WebSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws, ok := m.s[string(id)]
	if !ok {
		return ws, store.ErrNotFound
	}
	return ws, nil
}

func (m *memStore) TouchWebSession(ctx context.Context, id []byte, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws := m.s[string(id)]
	ws.LastSeen = t
	m.s[string(id)] = ws
	return nil
}

func (m *memStore) RecheckWebSession(ctx context.Context, id []byte, perms []string, display string, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws := m.s[string(id)]
	ws.Permissions, ws.CheckedAt = perms, t
	m.s[string(id)] = ws
	return nil
}

func (m *memStore) DeleteWebSession(ctx context.Context, id []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.s[string(id)]
	delete(m.s, string(id))
	return ok, nil
}

func (m *memStore) RecordAudit(ctx context.Context, a store.Actor, action, entity, key string, data any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audit = append(m.audit, a.Name+":"+action)
	if d, ok := data.(map[string]any); ok {
		m.lastReason, _ = d["reason"].(string)
	}
	return nil
}

type fakeDir struct {
	li    addir.LoginInfo
	err   error
	binds int
	pw    string
}

func (d *fakeDir) LoginInfo(ctx context.Context, u string) (addir.LoginInfo, error) {
	return d.li, d.err
}
func (d *fakeDir) Bind(ctx context.Context, dn, pw string) error {
	d.binds++
	if pw != d.pw {
		return addir.ErrInvalidCredentials
	}
	return nil
}

type fakeIDs struct {
	mu     sync.Mutex
	groups []string
	err    error
}

func (f *fakeIDs) Fresh(ctx context.Context, u string) (identity.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return identity.Identity{}, f.err
	}
	id := identity.Identity{Username: policy.NormalizeUser(u), SID: "S-1-5-21-1-2-3-1001"}
	for _, g := range f.groups {
		id.Groups = append(id.Groups, policy.Group{SID: g})
	}
	return id, nil
}

const admins, viewers = "S-1-5-21-1-2-3-2001", "S-1-5-21-1-2-3-2002"

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestManager(dir *fakeDir, ids *fakeIDs) (*Manager, *memStore, *clock) {
	st := &memStore{s: map[string]store.WebSession{}}
	roles := func(context.Context) (authz.Roles, error) {
		return authz.Roles{Admins: []authz.RoleGroup{{SID: admins}}, Viewers: []authz.RoleGroup{{SID: viewers}}}, nil
	}
	m := New(Config{}, dir, ids, nil, st, roles, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	c := &clock{t: time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)}
	m.now = c.now
	return m, st, c
}

func login(m *Manager, user, pw string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://filtre.example.internal/api/auth/login",
		bytes.NewBufferString(`{"username":"`+user+`","password":"`+pw+`"}`))
	r.RemoteAddr = "10.0.0.5:5000"
	w := httptest.NewRecorder()
	m.login(w, r)
	return w
}

func withCookie(w *httptest.ResponseRecorder) *http.Request {
	r := httptest.NewRequest("GET", "https://filtre.example.internal/api/v1/rules", nil)
	r.RemoteAddr = "10.0.0.5:5000"
	for _, c := range w.Result().Cookies() {
		r.AddCookie(c)
	}
	return r
}

func TestSessionTimeouts(t *testing.T) {
	ids := &fakeIDs{groups: []string{admins}}
	m, st, c := newTestManager(&fakeDir{li: addir.LoginInfo{DN: "CN=ahmet", Username: "ahmet"}, pw: "dogru"}, ids)
	w := login(m, "ahmet", "dogru")
	if w.Code != 200 {
		t.Fatalf("giriş: %d %s", w.Code, w.Body)
	}
	p, err := m.Principal(withCookie(w))
	if err != nil || p.Name != "ahmet" || !p.Perms.Has(authz.Manage) || !p.Perms.Has(authz.View) || p.Perms.Has(authz.Logs) {
		t.Fatalf("principal: %+v %v", p, err)
	}

	// Etkinlik hareketsizlik süresini uzatır.
	for range 19 { // 7 sa 55 dk
		c.t = c.t.Add(25 * time.Minute)
		if _, err := m.Principal(withCookie(w)); err != nil {
			t.Fatalf("etkin oturum düşmemeli (%s): %v", c.t, err)
		}
	}
	// 8 saati (mutlak) geçince düşer, etkin olsa bile.
	c.t = c.t.Add(10 * time.Minute)
	if _, err := m.Principal(withCookie(w)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("mutlak süre: %v", err)
	}
	if len(st.s) != 0 || !strings.Contains(strings.Join(st.audit, ","), "ahmet:session_end") || st.lastReason != "expired" {
		t.Errorf("oturum silinmeli: %v %v", st.s, st.audit)
	}

	// 30 dk hareketsizlik.
	w = login(m, "ahmet", "dogru")
	c.t = c.t.Add(30 * time.Minute)
	if _, err := m.Principal(withCookie(w)); !errors.Is(err, ErrNoSession) || st.lastReason != "idle" {
		t.Fatalf("hareketsizlik: %v %s", err, st.lastReason)
	}

	// Grup denetimi: yetkiler değişir, rol grubundan çıkınca oturum düşer;
	// dizine ulaşılamazsa (Resolver son bilinen gruplarla döner) sürer.
	w = login(m, "ahmet", "dogru")
	ids.mu.Lock()
	ids.groups = []string{viewers}
	ids.mu.Unlock()
	c.t = c.t.Add(11 * time.Minute)
	if p, err := m.Principal(withCookie(w)); err != nil || p.Perms.Has(authz.Manage) || !p.Perms.Has(authz.View) {
		t.Fatalf("yetki değişimi: %+v %v", p, err)
	}
	ids.mu.Lock()
	ids.err = identity.ErrDisabled
	ids.mu.Unlock()
	c.t = c.t.Add(11 * time.Minute)
	if _, err := m.Principal(withCookie(w)); !errors.Is(err, ErrNoSession) || st.lastReason != "user_disabled" {
		t.Fatalf("devre dışı hesap: %v %s", err, st.lastReason)
	}
}

func TestLoginFailureLimits(t *testing.T) {
	dir := &fakeDir{li: addir.LoginInfo{DN: "CN=ahmet", Username: "ahmet", Policy: addir.LockoutPolicy{Known: true}}, pw: "dogru"}
	m, _, _ := newTestManager(dir, &fakeIDs{groups: []string{admins}})
	for i := range 5 {
		if w := login(m, "ahmet", "yanlis"); w.Code != 401 {
			t.Fatalf("deneme %d: %d", i, w.Code)
		}
	}
	if w := login(m, "ahmet", "dogru"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("6. deneme sınırda: %d", w.Code)
	}
	if dir.binds != 5 {
		t.Errorf("sınırdan sonra bind yapılmamalı: %d", dir.binds)
	}
	// Başka kullanıcı etkilenmez; IP sınırı (20) ayrıca sayılır.
	if w := login(m, "veli", "dogru"); w.Code != 200 {
		t.Errorf("başka kullanıcı: %d", w.Code)
	}

	dir.err = &addir.UnavailableError{Err: errors.New("bağlantı reddedildi")}
	if w := login(m, "veli", "dogru"); w.Code != 503 || !strings.Contains(w.Body.String(), "yönetici token") {
		t.Errorf("DC yokken: %d %s", w.Code, w.Body)
	}
}

func TestUserLimit(t *testing.T) {
	m, _, _ := newTestManager(&fakeDir{}, &fakeIDs{})
	now := time.Now()
	cases := []struct {
		name  string
		li    addir.LoginInfo
		limit int
		guard string
	}{
		{"kilitleme yok", addir.LoginInfo{BadPwdCount: 9, Policy: addir.LockoutPolicy{Known: true}}, 5, ""},
		{"eşik 10", addir.LoginInfo{BadPwdCount: 3, BadPwdTime: now, Policy: addir.LockoutPolicy{Known: true, Threshold: 10, Window: time.Hour}}, 5, ""},
		{"eşik 4: sınır 3", addir.LoginInfo{Policy: addir.LockoutPolicy{Known: true, Threshold: 4}}, 3, ""},
		{"sayaç eşiğin bir altında", addir.LoginInfo{BadPwdCount: 3, BadPwdTime: now, Policy: addir.LockoutPolicy{Known: true, Threshold: 4, Window: time.Hour}}, 0, "lockout_threshold"},
		{"sayaç pencere dışında", addir.LoginInfo{BadPwdCount: 3, BadPwdTime: now.Add(-2 * time.Hour), Policy: addir.LockoutPolicy{Known: true, Threshold: 4, Window: time.Hour}}, 3, ""},
		{"okunamayan PSO: eşik 3 varsayılır", addir.LoginInfo{BadPwdCount: 2, BadPwdTime: now, Policy: addir.LockoutPolicy{Window: time.Hour}}, 0, "lockout_threshold"},
		{"okunamayan PSO, sayaç 1", addir.LoginInfo{BadPwdCount: 1, BadPwdTime: now, Policy: addir.LockoutPolicy{Window: time.Hour}}, 2, ""},
		{"eşik 1", addir.LoginInfo{Policy: addir.LockoutPolicy{Known: true, Threshold: 1}}, 0, "lockout_threshold"},
		{"kilitli", addir.LoginInfo{Locked: true}, 0, "account_locked"},
	}
	for _, c := range cases {
		limit, guard := m.userLimit(c.li, now)
		if guard != c.guard || (c.guard == "" && limit != c.limit) {
			t.Errorf("%s: limit %d guard %q", c.name, limit, guard)
		}
	}
}

func TestCheckCSRF(t *testing.T) {
	p := &authz.Principal{CSRF: "abc"}
	for _, c := range []struct {
		token, site, origin string
		ok                  bool
	}{
		{"abc", "same-origin", "", true},
		{"abc", "", "https://filtre.example.internal", true},
		{"abc", "", "", true},
		{"abd", "same-origin", "", false},
		{"", "same-origin", "", false},
		{"abc", "cross-site", "", false},
		{"abc", "same-site", "", false},
		{"abc", "", "https://kotu.example", false},
	} {
		r := httptest.NewRequest("POST", "https://filtre.example.internal/api/v1/rules", nil)
		if c.token != "" {
			r.Header.Set(CSRFHeader, c.token)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if CheckCSRF(r, p) != c.ok {
			t.Errorf("%+v", c)
		}
	}
}

func TestFailuresWindow(t *testing.T) {
	f := newFailures(time.Minute)
	t0 := time.Now()
	f.add("a", t0)
	f.add("a", t0.Add(30*time.Second))
	if f.count("a", t0.Add(59*time.Second)) != 2 || f.count("a", t0.Add(61*time.Second)) != 1 {
		t.Error("kayan pencere")
	}
	if d := f.retryAfter("a", t0.Add(61*time.Second)); d < 28*time.Second || d > 30*time.Second {
		t.Errorf("retryAfter %s", d)
	}
	f.gc(t0.Add(time.Hour))
	if len(f.m) != 0 {
		t.Error("gc")
	}
}

// Engelli IP her istekte audit satırı yazdıramaz; DC'ye giden eşzamanlı giriş
// sınırı dolunca istek 503 alır.
func TestBlockedAuditOnceAndBusy(t *testing.T) {
	dir := &fakeDir{li: addir.LoginInfo{DN: "CN=ahmet", Username: "ahmet", Policy: addir.LockoutPolicy{Known: true}}, pw: "dogru"}
	m, st, c := newTestManager(dir, &fakeIDs{groups: []string{admins}})
	for range 5 {
		login(m, "ahmet", "yanlis")
	}
	count := func() (n int) {
		st.mu.Lock()
		defer st.mu.Unlock()
		for _, a := range st.audit {
			if strings.HasSuffix(a, ":login_blocked") {
				n++
			}
		}
		return n
	}
	for range 50 {
		if w := login(m, "ahmet", "dogru"); w.Code != 429 {
			t.Fatalf("engelli hesap: %d", w.Code)
		}
	}
	if n := count(); n != 1 {
		t.Fatalf("50 engelli istek tek audit satırı yazmalı: %d", n)
	}
	c.t = c.t.Add(blockedAuditTTL + time.Second)
	for range 5 { // pencere yenilendi: yeniden engele kadar
		login(m, "ahmet", "yanlis")
	}
	login(m, "ahmet", "dogru")
	if n := count(); n != 2 {
		t.Fatalf("TTL sonrası engel yeniden yazılmalı: %d", n)
	}
	if w := login(m, strings.Repeat("a", maxUsernameLen+1), "x"); w.Code != 400 {
		t.Errorf("çok uzun kullanıcı adı: %d", w.Code)
	}

	// Eşzamanlı giriş sınırı dolu: bekleme süresi dolunca 503 + Retry-After.
	m.cfg.LookupTimeout = 50 * time.Millisecond
	for range cap(m.loginSem) {
		m.loginSem <- struct{}{}
	}
	binds := dir.binds
	if w := login(m, "veli", "dogru"); w.Code != 503 || w.Header().Get("Retry-After") == "" || dir.binds != binds {
		t.Fatalf("sınır doluyken: %d (bind %d→%d)", w.Code, binds, dir.binds)
	}
	for range cap(m.loginSem) {
		<-m.loginSem
	}
	if w := login(m, "veli", "dogru"); w.Code != 200 {
		t.Fatalf("sınır boşalınca giriş: %d %s", w.Code, w.Body)
	}
}
