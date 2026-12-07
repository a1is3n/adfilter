package state

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
)

type memLists map[string]string

func (m memLists) OpenList(sha string) (io.ReadCloser, error) {
	s, ok := m[sha]
	if !ok {
		return nil, ErrListMissing
	}
	return io.NopCloser(strings.NewReader(s)), nil
}

func baseDelta() *Delta {
	return &Delta{Version: 5, Full: true,
		Settings:   &Settings{DefaultPolicy: 1, ExemptDomains: []string{"corp.local"}, SessionTTL: 600},
		Policies:   []filter.Policy{{ID: 1, Name: "v"}, {ID: 2, Name: "k", BlockedCategories: []string{"ads"}}},
		Rules:      []policy.Rule{{ID: 1, SelectorType: policy.SelectorGroup, Selector: "IT", PolicyID: 2, Enabled: true}},
		Categories: []CategoryMeta{{ID: 7, Name: "ads", SHA256: "h1", Count: 1}},
	}
}

func TestModelApply(t *testing.T) {
	m := NewModel()
	m.Apply(baseDelta())
	if m.Version != 5 || len(m.Policies) != 2 || len(m.Rules) != 1 || m.Settings.DefaultPolicy != 1 {
		t.Fatalf("tam snapshot: %+v", m)
	}
	snapshotOf := m.Clone()

	ip := netip.MustParseAddr("::ffff:10.0.0.5")
	now := time.Now()
	m.Apply(&Delta{Version: 6, Sessions: []policy.Session{{IP: ip, Username: "ahmet", Groups: []policy.Group{{Name: "IT"}}, LastSeen: now}},
		DeletedPolicies: []uint32{99}, Rules: []policy.Rule{{ID: 2, SelectorType: policy.SelectorUser, Selector: "x", PolicyID: 1, Enabled: true}}})
	if m.Version != 6 || len(m.Rules) != 2 || m.Sessions[netip.MustParseAddr("10.0.0.5")].Username != "ahmet" {
		t.Fatalf("delta: %+v", m)
	}
	if len(snapshotOf.Rules) != 1 || len(snapshotOf.Sessions) != 0 {
		t.Fatal("Clone bağımsız olmalı")
	}
	// Touch sürümü değiştirmez, last_seen yalnızca ileri gider
	m.Apply(&Delta{Version: 6, Touches: []Touch{{IP: ip, LastSeen: now.Add(time.Minute)}, {IP: netip.MustParseAddr("10.9.9.9"), LastSeen: now}}})
	m.Apply(&Delta{Version: 6, Touches: []Touch{{IP: ip, LastSeen: now}}})
	if got := m.Sessions[ip.Unmap()].LastSeen; !got.Equal(now.Add(time.Minute)) || len(m.Sessions) != 1 {
		t.Fatalf("touch: %v %d", got, len(m.Sessions))
	}
	m.Apply(&Delta{Version: 7, DeletedRules: []uint32{2}, DeletedSessions: []netip.Addr{ip}})
	if len(m.Rules) != 1 || len(m.Sessions) != 0 {
		t.Fatal("silme")
	}
	// Full delta öncekileri atar
	m.Apply(&Delta{Version: 9, Full: true, Settings: &Settings{DefaultPolicy: 3}, Policies: []filter.Policy{{ID: 3}}})
	if len(m.Rules) != 0 || len(m.Policies) != 1 || len(m.Categories) != 0 {
		t.Fatal("full delta modeli sıfırlamalı")
	}
	if !(&Delta{Version: 3}).Empty() || (&Delta{Full: true}).Empty() {
		t.Fatal("Empty")
	}
}

func TestCompiler(t *testing.T) {
	lists := memLists{"h1": "ads.example\n", "h2": "ads.example\nmore.example\n"}
	c := &Compiler{Lists: lists}
	m := NewModel()
	m.Apply(baseDelta())
	now := time.Now()
	m.Apply(&Delta{Version: 6, Sessions: []policy.Session{
		{IP: netip.MustParseAddr("10.0.0.5"), Username: "ahmet", Groups: []policy.Group{{Name: "IT"}}, LastSeen: now.Add(-5 * time.Minute)},
		{IP: netip.MustParseAddr("10.0.0.6"), Username: "eski", LastSeen: now.Add(-11 * time.Minute)}, // TTL 10 dk
	}})
	snap, _, err := c.Build(m, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version != 6 || len(snap.Sessions) != 1 {
		t.Fatalf("süresi dolmuş oturum atlanmalı: %d", len(snap.Sessions))
	}
	if s := snap.Session(netip.MustParseAddr("10.0.0.5")); !s.ExpiresAt.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("ExpiresAt = last_seen + TTL olmalı: %v", s.ExpiresAt)
	}
	if r := snap.Decide(netip.MustParseAddr("10.0.0.5"), "x.ads.example", now); !r.Blocked() {
		t.Fatal("grup politikası ads kategorisini engellemeli")
	}
	if r := snap.Decide(netip.MustParseAddr("10.0.0.5"), "dns.google", now); r.Blocked() {
		t.Fatal("doh-bypass bu politikada seçili değil")
	}

	// Kategori kümesi değişmedikçe indeks yeniden kullanılır
	idx := snap.Categories
	m.Apply(&Delta{Version: 7, Rules: []policy.Rule{{ID: 9, SelectorType: policy.SelectorUser, Selector: "z", PolicyID: 1, Enabled: true}}})
	snap2, _, _ := c.Build(m, now)
	if snap2.Categories != idx {
		t.Fatal("indeks yeniden kullanılmalı")
	}
	m.Apply(&Delta{Version: 8, Categories: []CategoryMeta{{ID: 7, Name: "ads", SHA256: "h2", Count: 2}}})
	snap3, _, _ := c.Build(m, now)
	if snap3.Categories == idx || snap3.Categories.Len() != idx.Len()+1 {
		t.Fatal("liste değişince indeks yeniden kurulmalı")
	}

	// Eksik liste derlemeyi durdurmaz: kategori eşleşmez, bildirilir; liste
	// gelince (MissingRetry sonra) indeks yeniden kurulur.
	var reported []string
	c.OnMissing = func(cat, sha string, err error) {
		if errors.Is(err, ErrListMissing) {
			reported = append(reported, cat+"="+sha)
		}
	}
	c.MissingRetry = time.Millisecond
	m.Apply(&Delta{Version: 9, Categories: []CategoryMeta{{ID: 8, Name: "yeni", SHA256: "h9"}},
		Policies: []filter.Policy{{ID: 2, Name: "k", BlockedCategories: []string{"ads", "yeni"}}}})
	snap4, _, err := c.Build(m, now)
	if err != nil || !slices.Equal(c.Missing(), []string{"yeni"}) || !slices.Equal(reported, []string{"yeni=h9"}) {
		t.Fatalf("eksik liste: %v %v %v", err, c.Missing(), reported)
	}
	ses := &policy.Session{Username: "u", Groups: []policy.Group{{Name: "IT"}}, ExpiresAt: now.Add(time.Hour)}
	if r := snap4.DecideWithSession(netip.MustParseAddr("10.0.0.5"), ses, "x.yeni.example", now); r.Blocked() {
		t.Fatal("eksik kategori eşleşmemeli")
	}
	if r := snap4.DecideWithSession(netip.MustParseAddr("10.0.0.5"), ses, "ads.example", now); !r.Blocked() {
		t.Fatal("diğer kategoriler çalışmaya devam etmeli")
	}
	lists["h9"] = "yeni.example\n"
	time.Sleep(2 * time.Millisecond)
	snap5, _, _ := c.Build(m, now)
	if len(c.Missing()) != 0 || !snap5.DecideWithSession(netip.MustParseAddr("10.0.0.5"), ses, "x.yeni.example", now).Blocked() {
		t.Fatalf("gelen liste kullanılmalı: %v", c.Missing())
	}
	// Tanımsız politikaya işaret eden kural atlanır, kalan durum derlenir
	m2 := NewModel()
	m2.Apply(baseDelta())
	m2.Apply(&Delta{Version: 6, DeletedPolicies: []uint32{2}})
	snap6, skipped, err := c.Build(m2, now)
	if err != nil || len(skipped) != 1 || skipped[0].Kind != "rule" || skipped[0].Key != "1" || snap6 == nil {
		t.Fatalf("tanımsız politikaya işaret eden kural atlanmalı: %v %v", skipped, err)
	}
}
