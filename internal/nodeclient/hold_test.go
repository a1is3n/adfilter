package nodeclient

import (
	"net/netip"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

func holdModel(now time.Time) *state.Model {
	m := state.NewModel()
	m.Version = 5
	m.Settings.DefaultPolicy = 1
	m.Policies[1] = filter.Policy{ID: 1, Name: "beyaz", AllowlistOnly: true}
	m.Policies[2] = filter.Policy{ID: 2, Name: "personel"}
	m.Rules[1] = policy.Rule{ID: 1, SelectorType: policy.SelectorUser, Selector: "ahmet", PolicyID: 2, Priority: 10, Enabled: true}
	m.Sessions[netip.MustParseAddr("10.0.0.5")] = policy.Session{IP: netip.MustParseAddr("10.0.0.5"), Username: "ahmet",
		LastSeen: now.Add(-10 * time.Minute)}
	// TTL'i (15 dk) koptuğu anda zaten dolmuş oturum korunmaz.
	m.Sessions[netip.MustParseAddr("10.0.0.6")] = policy.Session{IP: netip.MustParseAddr("10.0.0.6"), Username: "ahmet",
		LastSeen: now.Add(-20 * time.Minute)}
	return m
}

// policyAt t anında IP'ye uygulanan politika adını döner.
func policyAt(t *testing.T, c *Client, m *state.Model, ip string, at time.Time) string {
	t.Helper()
	c.mu.Lock()
	eff := c.withHeld(m, at)
	c.mu.Unlock()
	snap, _, err := c.compiler.Build(eff, at)
	if err != nil {
		t.Fatal(err)
	}
	return snap.Decide(netip.MustParseAddr(ip), "example.org", at).Policy.Name
}

// Kontrol düzlemi koptuğunda geçerli oturumlar SessionHold boyunca korunur;
// bağlantı gelince HoldGrace'e iner; güncel oturum korunanı ezer.
func TestSessionHold(t *testing.T) {
	c, err := New(Config{Addr: "x:1", Token: "t", StateDir: t.TempDir(), SessionHold: 8 * time.Hour}, &engine.Store{})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	m := holdModel(t0)
	c.mu.Lock()
	n := c.startHold(m, t0)
	c.mu.Unlock()
	if n != 1 {
		t.Fatalf("korunan oturum sayısı %d", n)
	}
	if p := policyAt(t, c, m, "10.0.0.5", t0.Add(20*time.Minute)); p != "personel" {
		t.Errorf("TTL dolduktan sonra korunmalı: %s", p)
	}
	if p := policyAt(t, c, m, "10.0.0.5", t0.Add(7*time.Hour)); p != "personel" {
		t.Errorf("7 saatte korunmalı: %s", p)
	}
	if p := policyAt(t, c, m, "10.0.0.6", t0.Add(20*time.Minute)); p != "beyaz" {
		t.Errorf("koptuğunda süresi dolmuş oturum korunmamalı: %s", p)
	}
	// Bağlantı geldi: koruma HoldGrace'e (10 dk) iner.
	c.mu.Lock()
	c.heldUntil = minTime(c.heldUntil, t0.Add(time.Hour).Add(c.cfg.HoldGrace))
	c.mu.Unlock()
	if p := policyAt(t, c, m, "10.0.0.5", t0.Add(time.Hour+5*time.Minute)); p != "personel" {
		t.Errorf("geçiş süresinde korunmalı: %s", p)
	}
	// IP'de başka kullanıcının güncel oturumu varsa o kazanır.
	m2 := m.Clone()
	m2.Sessions[netip.MustParseAddr("10.0.0.5")] = policy.Session{IP: netip.MustParseAddr("10.0.0.5"), Username: "veli",
		LastSeen: t0.Add(time.Hour)}
	if p := policyAt(t, c, m2, "10.0.0.5", t0.Add(time.Hour+time.Minute)); p != "beyaz" {
		t.Errorf("güncel oturum korunanı ezmeli: %s", p)
	}
	if p := policyAt(t, c, m, "10.0.0.5", t0.Add(time.Hour+11*time.Minute)); p != "beyaz" {
		t.Errorf("geçiş süresinden sonra düşmeli: %s", p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held != nil {
		t.Error("süresi dolan koruma bırakılmalı")
	}
}

func TestSessionHoldOff(t *testing.T) {
	c, err := New(Config{Addr: "x:1", Token: "t", StateDir: t.TempDir(), SessionHold: -1}, &engine.Store{})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	c.mu.Lock()
	n := c.startHold(holdModel(t0), t0)
	c.mu.Unlock()
	if n != 0 {
		t.Fatal("kapalıyken oturum korunmamalı")
	}
}
