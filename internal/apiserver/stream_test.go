package apiserver

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/nodeclient"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
)

var sys = store.Actor{Name: "test"}

// node bir test DNS düğümüdür (CoreDNS'siz; yalnızca istemci ve Store).
type node struct {
	t      *testing.T
	client *nodeclient.Client
	store  *engine.Store
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	logs   []string
}

func (n *node) logf(level string) func(string, ...any) {
	return func(f string, a ...any) {
		n.mu.Lock()
		n.logs = append(n.logs, level+": "+fmt.Sprintf(f, a...))
		n.mu.Unlock()
	}
}

func (n *node) hasLog(sub string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, l := range n.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (n *node) stop() {
	n.cancel()
	<-n.done
}

func (e *env) newToken(name string) string {
	_, tok, err := e.app.Store.CreateNodeToken(context.Background(), sys, name)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// startNode bir düğüm istemcisi başlatır; persisted true ise önce diskteki
// snapshot yüklenir.
func (e *env) startNode(token, stateDir string, persisted bool) *node {
	e.t.Helper()
	n := &node{t: e.t, store: &engine.Store{}, done: make(chan struct{})}
	cl, err := nodeclient.New(nodeclient.Config{Addr: e.app.NodeAddr.String(), Token: token, CAFile: e.app.CertFile,
		StateDir: stateDir, NodeName: "test", Watchdog: 2 * time.Second,
		Infof: n.logf("INFO"), Warnf: n.logf("WARN"), Errorf: n.logf("ERROR")}, n.store)
	if err != nil {
		e.t.Fatal(err)
	}
	n.client = cl
	if persisted {
		if ok, err := cl.LoadPersisted(); !ok || err != nil {
			e.t.Fatalf("diskteki snapshot yüklenemedi: %v %v", ok, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	go func() { defer close(n.done); cl.Run(ctx) }()
	e.t.Cleanup(func() {
		cancel()
		<-n.done
		if e.t.Failed() {
			n.mu.Lock()
			e.t.Logf("düğüm logları:\n%s", strings.Join(n.logs, "\n"))
			n.mu.Unlock()
		}
	})
	return n
}

func (e *env) version() uint64 {
	v, err := e.app.Store.Version(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (n *node) decide(ip, q string) engine.Result {
	s := n.store.Load()
	if s == nil {
		n.t.Fatal("düğümde snapshot yok")
	}
	return s.Decide(netip.MustParseAddr(ip), q, time.Now())
}

func TestStreamSnapshotAndDeltas(t *testing.T) {
	e := startApp(t)
	ctx := context.Background()
	st := e.app.Store
	n := e.startNode(e.newToken("dns1"), t.TempDir(), false)

	select {
	case <-n.client.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("ilk snapshot gelmedi")
	}
	if n.client.Version() != e.version() || e.app.Stream.Stats.FullSent.Load() != 1 {
		t.Fatalf("tam snapshot: düğüm %d, API %d", n.client.Version(), e.version())
	}
	if r := n.decide("10.0.0.5", "dns.google"); r.Blocked() {
		t.Fatal("varsayılan politika henüz doh-bypass engellemiyor")
	}

	// Kategori + liste + politika + kural: NOTIFY ile delta gelmeli, liste indirilmeli
	cat, _ := st.CreateCategory(ctx, sys, "social", "", false)
	sha, cnt, _ := e.app.Blobs.Put([]string{"facebook.com"})
	st.SetCategoryList(ctx, sys, cat.ID, sha, cnt)
	p, err := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Personel", BlockedCategories: []string{"social", "doh-bypass"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "group", Selector: "IT", PolicyID: p.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "subnet", Selector: "10.99.0.0/16", PolicyID: p.ID}); err != nil {
		t.Fatal(err)
	}
	want := e.version()
	eventually(t, "delta düğüme ulaşmalı", func() bool { return n.client.Version() == want })
	if e.app.Stream.Stats.FullSent.Load() != 1 || e.app.Stream.Stats.DeltaSent.Load() == 0 {
		t.Fatal("değişiklikler tam snapshot değil delta olarak gitmeli")
	}
	if r := n.decide("10.99.1.1", "www.facebook.com"); !r.Blocked() || r.Verdict.Category != "social" {
		t.Fatalf("indirilen liste ile engellenmeli: %+v", r)
	}
	if !n.hasLog("kategori listesi indirildi: social") {
		t.Fatal("liste indirilmeli")
	}

	// Oturum: yeni oturum delta ile, last_seen touch ile gelir
	ip := netip.MustParseAddr("10.0.0.5")
	now := time.Now().Truncate(time.Millisecond)
	if _, err := st.UpsertSession(ctx, policy.Session{IP: ip, Username: "ahmet", Groups: []policy.Group{{Name: "IT"}}, LastSeen: now}, "test"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "oturum düğüme ulaşmalı", func() bool { return n.decide("10.0.0.5", "facebook.com").Blocked() })
	vBefore := n.client.Version()
	later := now.Add(3 * time.Minute)
	touch := []state.Touch{{IP: ip, LastSeen: later}}
	st.TouchSessions(ctx, touch)
	if err := e.app.Hub.PublishTouches(ctx, touch); err != nil {
		t.Fatal(err)
	}
	eventually(t, "touch düğüme ulaşmalı", func() bool {
		s := n.store.Load().Session(ip)
		return s != nil && s.LastSeen.Equal(later)
	})
	if n.client.Version() != vBefore {
		t.Fatal("touch sürümü değiştirmemeli")
	}
	if s := n.store.Load().Session(ip); !s.ExpiresAt.Equal(later.Add(15 * time.Minute)) {
		t.Fatalf("sona erme düğümde last_seen + TTL hesaplanmalı: %v", s.ExpiresAt)
	}

	// Oturum düşürülünce düğümden de kalkar
	st.DeleteSession(ctx, sys, ip)
	eventually(t, "oturum silinmeli", func() bool { return n.store.Load().Session(ip) == nil })

	// Keepalive mesajları gelir ve sürüm değişmez
	k := e.app.Stream.Stats.KeepaliveSent.Load()
	eventually(t, "keepalive", func() bool { return e.app.Stream.Stats.KeepaliveSent.Load() > k })
}

func TestStreamResumeAndPersistence(t *testing.T) {
	e := startApp(t)
	ctx := context.Background()
	st := e.app.Store
	tok := e.newToken("dns1")
	dir := t.TempDir()

	n := e.startNode(tok, dir, false)
	<-n.client.Ready()
	eventually(t, "snapshot diske yazılmalı", func() bool {
		_, err := os.Stat(filepath.Join(dir, "state.json"))
		return err == nil
	})
	n.stop()

	// Düğüm kapalıyken değişiklik
	p, _ := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Kısıtlı", BlockedCategories: []string{"doh-bypass"}})
	st.CreateRule(ctx, sys, store.RuleInput{Type: "ip", Selector: "10.0.0.7", PolicyID: p.ID})

	full, delta := e.app.Stream.Stats.FullSent.Load(), e.app.Stream.Stats.DeltaSent.Load()
	n2 := e.startNode(tok, dir, true) // diskten yükle, kaldığı sürümden devam et
	want := e.version()
	eventually(t, "kaldığı yerden devam", func() bool { return n2.client.Version() == want })
	if e.app.Stream.Stats.FullSent.Load() != full || e.app.Stream.Stats.DeltaSent.Load() <= delta {
		t.Fatal("yeniden bağlanan düğüm tam snapshot değil delta almalı")
	}
	if !n2.decide("10.0.0.7", "dns.google").Blocked() {
		t.Fatal("aradaki değişiklik uygulanmalı")
	}
	n2.stop()

	// Değişiklik günlüğü budanırsa tam snapshot gelir
	st.CreateRule(ctx, sys, store.RuleInput{Type: "ip", Selector: "10.0.0.8", PolicyID: p.ID})
	st.PruneChanges(ctx, time.Now().Add(time.Minute))
	full = e.app.Stream.Stats.FullSent.Load()
	n3 := e.startNode(tok, dir, true)
	want = e.version()
	eventually(t, "budama sonrası", func() bool { return n3.client.Version() == want })
	if e.app.Stream.Stats.FullSent.Load() != full+1 {
		t.Fatal("budanmış aralık için tam snapshot gönderilmeli")
	}
	n3.stop()

	// API kapalıyken: diskteki snapshot ile çalışılır
	e.app.Close()
	n4 := e.startNode(tok, dir, true)
	if !n4.decide("10.0.0.8", "dns.google").Blocked() {
		t.Fatal("API kapalıyken son snapshot ile karar verilmeli")
	}
	eventually(t, "bağlantı hatası loglanmalı", func() bool { return n4.hasLog("son snapshot ile devam ediliyor") })

	// Bozuk dosya reddedilir
	path := filepath.Join(dir, "state.json")
	data, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(data), "Kısıtlı", "Kurcalı", 1)), 0o600)
	cl, _ := nodeclient.New(nodeclient.Config{Addr: "127.0.0.1:1", Token: tok, StateDir: dir}, &engine.Store{})
	if _, err := cl.LoadPersisted(); err == nil {
		t.Fatal("değiştirilmiş snapshot dosyası reddedilmeli")
	}
}

func TestStreamOldSnapshotWarning(t *testing.T) {
	dir := t.TempDir()
	m := state.NewModel()
	m.Apply(&state.Delta{Version: 3, Full: true, Settings: &state.Settings{DefaultPolicy: 1}})
	m.Policies[1] = filterPolicy(1)
	if err := nodeclient.SaveModel(filepath.Join(dir, "state.json"), m); err != nil {
		t.Fatal(err)
	}
	n := &node{t: t}
	cl, _ := nodeclient.New(nodeclient.Config{Addr: "127.0.0.1:1", Token: "x", StateDir: dir, MaxAge: time.Nanosecond,
		Infof: n.logf("INFO"), Warnf: n.logf("WARN")}, &engine.Store{})
	time.Sleep(time.Millisecond)
	if ok, err := cl.LoadPersisted(); !ok || err != nil {
		t.Fatal(err)
	}
	if !n.hasLog("WARN: diskteki snapshot çok eski") {
		t.Fatalf("eski snapshot uyarısı bekleniyordu: %v", n.logs)
	}
}

func TestStreamAuth(t *testing.T) {
	e := startApp(t)
	ctx := context.Background()

	// Geçersiz token: hiç durum alınmaz
	bad := e.startNode("adfn_1_yanlis", t.TempDir(), false)
	select {
	case <-bad.client.Ready():
		t.Fatal("geçersiz token ile durum alınmamalı")
	case <-time.After(time.Second):
	}
	if !bad.hasLog("token'ını reddetti") {
		t.Fatalf("reddedilme loglanmalı: %v", bad.logs)
	}

	// İptal: açık akış kapanır, düğüm son snapshot ile çalışmaya devam eder
	tok := e.newToken("dns2")
	n := e.startNode(tok, t.TempDir(), false)
	<-n.client.Ready()
	id, _ := e.app.Store.AuthenticateNode(ctx, tok)
	eventually(t, "bağlı akış", func() bool { return e.app.Hub.Connected()[id.TokenID] == 1 })
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/nodes/%d", id.TokenID), nil); r.code != 204 {
		t.Fatalf("iptal: %d", r.code)
	}
	eventually(t, "akış kapanmalı", func() bool { return e.app.Hub.Connected()[id.TokenID] == 0 })
	eventually(t, "iptal loglanmalı", func() bool { return n.hasLog("token'ını reddetti") })
	if n.store.Load() == nil {
		t.Fatal("iptal sonrası son snapshot korunmalı")
	}

	// Liste indirme ucu da token ister
	cat, _ := e.app.Store.GetCategoryByName(ctx, "doh-bypass")
	url := fmt.Sprintf("https://%s/v1/categories/%d/%s", e.app.NodeAddr, cat.ID, cat.SHA256)
	for tokn, want := range map[string]int{"": 401, tok: 401, e.newToken("dns3"): 200} {
		req, _ := newReq(url, tokn)
		res, err := e.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("token %q: %d, beklenen %d", tokn, res.StatusCode, want)
		}
	}
}
