package apiserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

// tcpProxy test PostgreSQL'inin önünde kesilebilir bir TCP vekilidir: Cut
// açık bağlantıları kapatır ve yenilerini reddeder (PostgreSQL düştü),
// Restore yeniden geçirir.
type tcpProxy struct {
	ln     net.Listener
	target string

	mu    sync.Mutex
	cut   bool
	conns map[net.Conn]struct{}
}

func startProxy(t *testing.T, target string) *tcpProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpProxy{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go p.serve()
	t.Cleanup(func() { ln.Close(); p.Cut() })
	return p
}

func (p *tcpProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		cut := p.cut
		if !cut {
			p.conns[c] = struct{}{}
		}
		p.mu.Unlock()
		if cut {
			c.Close()
			continue
		}
		go p.pipe(c)
	}
}

func (p *tcpProxy) pipe(c net.Conn) {
	defer p.drop(c)
	up, err := net.DialTimeout("tcp", p.target, 5*time.Second)
	if err != nil {
		return
	}
	defer p.drop(up)
	p.mu.Lock()
	p.conns[up] = struct{}{}
	p.mu.Unlock()
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func (p *tcpProxy) drop(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

// Cut PostgreSQL'i düşürür: açık bağlantılar kapanır, yenileri reddedilir.
func (p *tcpProxy) Cut() {
	p.mu.Lock()
	p.cut = true
	for c := range p.conns {
		c.Close()
	}
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
}

// Restore PostgreSQL'i geri getirir.
func (p *tcpProxy) Restore() {
	p.mu.Lock()
	p.cut = false
	p.mu.Unlock()
}

// PostgreSQL düşünce (API ayakta) düğüm akışları kapatılır ve düğüm
// oturumlarını korumaya alır: heartbeat'ler kaydedilemese de oturumlar 15
// dk'lık TTL'den sonra da sürer. database_down olayı veritabanından bağımsız
// olarak loga (Graylog) yazılır. PostgreSQL dönünce düğüm yeniden bağlanır,
// koruma 10 dk'ya iner ve biten kesinti tek seferlik uyarı olarak kaydedilir.
func TestDatabaseOutageHoldsSessions(t *testing.T) {
	var proxy *tcpProxy
	e := startAppWith(t, func(c *Config) {
		u, err := url.Parse(c.DatabaseURL)
		if err != nil {
			t.Fatal(err)
		}
		proxy = startProxy(t, u.Host)
		u.Host = proxy.ln.Addr().String()
		c.DatabaseURL = u.String()
		c.DatabaseDownAfter = 300 * time.Millisecond
		c.Alerts.CheckInterval = 500 * time.Millisecond
	})
	ctx := context.Background()
	st := e.app.Store

	p, err := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Personel"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "user", Selector: "ahmet", PolicyID: p.ID}); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.0.0.5")
	if _, err := st.UpsertSession(ctx, policy.Session{IP: ip, Username: "ahmet", LastSeen: time.Now()}, "test"); err != nil {
		t.Fatal(err)
	}
	n := e.startNode(e.newToken("dns1"), t.TempDir(), false)
	policyAt := func(at time.Time) string {
		s := n.store.Load()
		if s == nil {
			return ""
		}
		return s.Decide(ip, "example.org", at).Policy.Name
	}
	eventually(t, "oturum düğüme ulaşmalı", func() bool { return policyAt(time.Now()) == "Personel" })
	t0 := time.Now()
	if policyAt(t0.Add(20*time.Minute)) == "Personel" {
		t.Fatal("koruma yokken oturum TTL'de (15 dk) düşmeli")
	}

	// PostgreSQL düştü.
	proxy.Cut()
	eventually(t, "database_down olayı Graylog'a (loga) gitmeli", func() bool {
		return strings.Contains(e.logs.String(), "event=alert_firing alert=database_down")
	})
	if !e.app.db.Down() {
		t.Fatal("veritabanı erişilemez sayılmalı")
	}
	eventuallyWithin(t, 10*time.Second, "düğüm akışı kapanmalı ve oturumlar korunmaya alınmalı", func() bool {
		return n.hasLog("oturum en fazla") && policyAt(t0.Add(20*time.Minute)) == "Personel"
	})
	if !strings.Contains(e.logs.String(), "event=node_stream_dropped") {
		t.Fatal("API akışı kapattığını loglamalı")
	}
	if policyAt(t0.Add(7*time.Hour)) != "Personel" {
		t.Fatal("oturum session_hold (8 saat) boyunca korunmalı")
	}

	// PostgreSQL döndü: olay kapanır, düğüm yeniden bağlanır, koruma 10 dk'ya iner.
	proxy.Restore()
	eventually(t, "alert_resolved loglanmalı", func() bool {
		return strings.Contains(e.logs.String(), "event=alert_resolved alert=database_down")
	})
	eventuallyWithin(t, 30*time.Second, "düğüm yeniden bağlanmalı", func() bool {
		return n.hasLog("kontrol düzlemine bağlanıldı")
	})
	eventuallyWithin(t, 20*time.Second, "koruma 10 dk'ya inmeli", func() bool {
		return policyAt(t0.Add(20*time.Minute)) != "Personel"
	})
	if policyAt(time.Now().Add(5*time.Minute)) != "Personel" {
		t.Fatal("geçiş süresinde (10 dk) oturum korunmalı")
	}
	eventually(t, "biten kesinti tek seferlik uyarı olarak kaydedilmeli", func() bool {
		al, err := st.ListAlerts(ctx, t0.Add(-time.Minute))
		return err == nil && slices.ContainsFunc(al, func(a store.Alert) bool {
			return a.Kind == "database_down" && a.ResolvedAt != nil && strings.Contains(a.Title, "erişilemedi")
		})
	})
}

// dbHealth durum makinesi: after dolmadan erişilemez sayılmaz, geçişte onDown
// bir kez çağrılır, dönüşte kesinti kaydedilir ve bir saat bildirilir.
func TestDBHealthObserve(t *testing.T) {
	calls := 0
	h := &dbHealth{after: 30 * time.Second, log: slog.New(slog.NewTextHandler(io.Discard, nil)), onDown: func() { calls++ }}
	t0 := time.Now()
	errDB := errors.New("bağlantı reddedildi")
	h.observe(errDB, t0)
	h.observe(errDB, t0.Add(29*time.Second))
	if h.Down() || calls != 0 {
		t.Fatal("30 sn dolmadan erişilemez sayılmamalı")
	}
	h.observe(errDB, t0.Add(30*time.Second))
	h.observe(errDB, t0.Add(35*time.Second))
	if !h.Down() || calls != 1 {
		t.Fatalf("erişilemez sayılmalı ve onDown bir kez çağrılmalı: down=%v calls=%d", h.Down(), calls)
	}
	if _, ok := h.lastOutage(t0.Add(35 * time.Second)); ok {
		t.Fatal("süren kesinti biten kesinti olarak dönmemeli")
	}
	h.observe(nil, t0.Add(40*time.Second))
	if h.Down() {
		t.Fatal("başarılı ping ile erişilebilir sayılmalı")
	}
	out, ok := h.lastOutage(t0.Add(41 * time.Second))
	if !ok || !out.Start.Equal(t0) || !out.End.Equal(t0.Add(40*time.Second)) {
		t.Fatalf("kesinti ilk başarısız ping'den dönüşe kadar olmalı: %+v %v", out, ok)
	}
	if _, ok := h.lastOutage(t0.Add(2 * time.Hour)); ok {
		t.Fatal("bir saatten eski kesinti bildirilmemeli")
	}
	// Kısa bir aksama (after dolmadan düzelen) kesinti sayılmaz.
	h.observe(errDB, t0.Add(3*time.Hour))
	h.observe(nil, t0.Add(3*time.Hour+10*time.Second))
	if _, ok := h.lastOutage(t0.Add(3*time.Hour + 11*time.Second)); ok || calls != 1 {
		t.Fatal("after dolmadan düzelen aksama kesinti değildir")
	}
}
