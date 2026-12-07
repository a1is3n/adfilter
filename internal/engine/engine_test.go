package engine

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
)

func testSnapshot(t testing.TB) *Snapshot {
	b := domain.NewBuilder()
	id, _ := b.Category("social")
	b.Add(id, "social.example")
	idx := b.Build()

	pols := map[uint32]*filter.Compiled{}
	for _, p := range []filter.Policy{
		{ID: 1, Name: "Varsayılan"},
		{ID: 2, Name: "Kısıtlı", BlockedCategories: []string{"social"}, Blacklist: []string{"corp.local"}},
	} {
		c, err := filter.Compile(p, idx, nil)
		if err != nil {
			t.Fatal(err)
		}
		pols[p.ID] = c
	}
	rs, errs := policy.Compile([]policy.Rule{
		{ID: 1, SelectorType: policy.SelectorGroup, Selector: "Personel", PolicyID: 2, Enabled: true},
		{ID: 2, SelectorType: policy.SelectorSubnet, Selector: "10.8.0.0/16", PolicyID: 99, Enabled: true},
	}, policy.Options{DefaultPolicyID: 1})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	exempt, _ := domain.NewSet("corp.local")
	ip := netip.MustParseAddr("10.0.0.5")
	return &Snapshot{
		Rules: rs, Policies: pols, Categories: idx, Exempt: exempt,
		Sessions: map[netip.Addr]*policy.Session{
			ip: {IP: ip, Username: "veli", Groups: []policy.Group{{Name: "Personel"}},
				ExpiresAt: time.Now().Add(time.Hour)},
		},
	}
}

func TestDecide(t *testing.T) {
	s := testSnapshot(t)
	now := time.Now()
	ip := netip.MustParseAddr

	r := s.Decide(ip("10.0.0.5"), "www.social.example", now)
	if !r.Blocked() || r.Decision.RuleID != 1 || r.Decision.Username != "veli" || r.Decision.Group != "Personel" {
		t.Fatalf("oturumlu engel: %+v", r)
	}
	if r := s.Decide(ip("::ffff:10.0.0.5"), "www.social.example", now); !r.Blocked() {
		t.Fatal("mapped istemci IP'si oturumla eşleşmeli")
	}
	if r := s.Decide(ip("10.0.0.6"), "www.social.example", now); r.Blocked() || r.Decision.PolicyID != 1 {
		t.Fatalf("oturumsuz: %+v", r)
	}
	// Muaf domain, politika kara listesinde olsa bile filtrelenmez
	r = s.Decide(ip("10.0.0.5"), "dc1.corp.local", now)
	if !r.Exempt || r.Blocked() || r.Policy != nil || r.Matched != "corp.local" {
		t.Fatalf("muaf: %+v", r)
	}
	// Tanımsız politikaya işaret eden kural (doğrulanmamış snapshot) varsayılana düşer
	if r := s.Decide(ip("10.9.1.1"), "x.example", now); r.Policy == nil || r.Policy.ID != 1 {
		t.Fatalf("tanımsız politika varsayılana düşmeli: %+v", r)
	}
}

func TestDecideWithSessionSimulation(t *testing.T) {
	s := testSnapshot(t)
	sim := &policy.Session{Username: "test", Groups: []policy.Group{{Name: "personel"}}, ExpiresAt: time.Now().Add(time.Minute)}
	r := s.DecideWithSession(netip.MustParseAddr("192.168.1.1"), sim, "social.example", time.Now())
	if !r.Blocked() || r.Decision.Code != policy.ReasonGroup {
		t.Fatalf("simülasyon: %+v", r)
	}
}

func TestStoreConcurrentSwap(t *testing.T) {
	var st Store
	if st.Load() != nil {
		t.Fatal("boş store nil dönmeli")
	}
	a, b := testSnapshot(t), testSnapshot(t)
	a.Version, b.Version = 1, 2
	st.Swap(a)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				s := st.Load()
				s.Decide(netip.MustParseAddr("10.0.0.5"), "social.example", time.Now())
			}
		}()
	}
	for j := 0; j < 100; j++ {
		if j%2 == 0 {
			st.Swap(b)
		} else {
			st.Swap(a)
		}
	}
	wg.Wait()
}

func BenchmarkDecide(b *testing.B) {
	s := testSnapshot(b)
	ip := netip.MustParseAddr("10.0.0.5")
	now := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.Decide(ip, "img.cdn.www.social.example", now)
	}
}

func TestCheckCNAMEs(t *testing.T) {
	s := testSnapshot(t)
	now := time.Now()
	user := netip.MustParseAddr("10.0.0.5") // Personel -> politika 2 (social engelli)
	anon := netip.MustParseAddr("10.0.0.6") // varsayılan, serbest

	r := s.Decide(user, "track.example.org", now)
	if r.Blocked() {
		t.Fatal("sorgu adı izinli olmalı")
	}
	if !s.CheckCNAMEs(&r, []string{"edge.example.net", "img.social.example"}) {
		t.Fatal("engelli CNAME hedefi sorguyu engellemeli")
	}
	if r.CNAME != "img.social.example" || r.Verdict.Category != "social" || !r.Blocked() {
		t.Fatalf("got %+v", r)
	}
	exp := r.Explanation()
	for _, want := range []string{"Grup kuralı", "politika 2", "social kategorisinde", "CNAME img.social.example"} {
		if !strings.Contains(exp, want) {
			t.Errorf("açıklama %q içermeli: %s", want, exp)
		}
	}

	// Aynı zincir serbest politikada engellenmez
	r = s.Decide(anon, "track.example.org", now)
	if s.CheckCNAMEs(&r, []string{"img.social.example"}) || r.CNAME != "" {
		t.Fatalf("serbest politika: %+v", r)
	}

	// Muaf hedef atlanır (politika 2 corp.local'ı kara listeye almış olsa da)
	r = s.Decide(user, "intranet.example.org", now)
	if s.CheckCNAMEs(&r, []string{"web.corp.local"}) {
		t.Fatal("muaf CNAME hedefi engellememeli")
	}

	// Muaf sorgu için kontrol yapılmaz
	r = s.Decide(user, "dc.corp.local", now)
	if s.CheckCNAMEs(&r, []string{"img.social.example"}) {
		t.Fatal("muaf sorgu CNAME ile engellenmemeli")
	}
	if !strings.Contains(r.Explanation(), "Muaf domain") {
		t.Errorf("muaf açıklama: %s", r.Explanation())
	}
}

func TestCheckCNAMEsWhitelist(t *testing.T) {
	b := domain.NewBuilder()
	id, _ := b.Category("social")
	b.Add(id, "social.example")
	idx := b.Build()
	p, err := filter.Compile(filter.Policy{ID: 1, BlockedCategories: []string{"social"},
		Whitelist: []string{"business.example", "ok.social.example"}}, idx, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := policy.Compile(nil, policy.Options{DefaultPolicyID: 1})
	exempt, _ := domain.NewSet()
	s := &Snapshot{Rules: rs, Policies: map[uint32]*filter.Compiled{1: p}, Categories: idx, Exempt: exempt}
	ip := netip.MustParseAddr("10.0.0.1")

	// Beyaz listedeki sorgu adının zinciri denetlenmez
	r := s.Decide(ip, "www.business.example", time.Now())
	if s.CheckCNAMEs(&r, []string{"cdn.social.example"}) {
		t.Fatal("beyaz listedeki sorgu CNAME ile engellenmemeli")
	}
	// Beyaz listedeki hedef engellemez, sonraki engelli hedef engeller
	r = s.Decide(ip, "x.example.org", time.Now())
	if s.CheckCNAMEs(&r, []string{"a.ok.social.example"}) {
		t.Fatal("beyaz listedeki hedef engellememeli")
	}
	if !s.CheckCNAMEs(&r, []string{"a.ok.social.example", "b.social.example"}) || r.CNAME != "b.social.example" {
		t.Fatalf("got %+v", r)
	}
}
