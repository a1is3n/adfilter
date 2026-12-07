package api

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

type countingLists struct{ opened atomic.Int32 }

func (c *countingLists) OpenList(string) (io.ReadCloser, error) {
	c.opened.Add(1)
	return io.NopCloser(strings.NewReader("casino.example\n")), nil
}

// Heartbeat'in politika kararı kategori listelerini okumaz (açılışta veya
// liste güncellemesinden sonra milyonlarca domainlik indeksi beklemez), ama
// kategorili politika ve grup kuralı düğümlerdekiyle aynı çözülür.
func TestEffectiveWithoutLists(t *testing.T) {
	ctx := context.Background()
	st := store.New(testdb.New(t))
	a := store.Actor{Name: "test"}
	cats, err := st.ListCategories(ctx)
	if err != nil || len(cats) == 0 {
		t.Fatalf("kategoriler: %v %v", cats, err)
	}
	if _, err := st.SetCategoryList(ctx, a, cats[0].ID, strings.Repeat("ab", 32), 1); err != nil {
		t.Fatal(err)
	}
	pol, err := st.CreatePolicy(ctx, a, store.PolicyInput{Name: "Muhasebe", BlockedCategories: []string{cats[0].Name}})
	if err != nil {
		t.Fatal(err)
	}
	sid := "S-1-5-21-1-2-3-1106"
	if _, err := st.CreateRule(ctx, a, store.RuleInput{Type: "group", Selector: "Muhasebe", SID: sid, PolicyID: pol.ID}); err != nil {
		t.Fatal(err)
	}
	lists := &countingLists{}
	s := &Server{sim: simulator{store: st, lists: lists}}
	ip := netip.MustParseAddr("10.1.2.3")
	sess := &policy.Session{IP: ip, Username: "ahmet", Groups: []policy.Group{{SID: sid, Name: "Muhasebe"}}}
	d, name, err := s.Effective(ctx, ip, sess)
	if err != nil || name != "Muhasebe" || d.PolicyID != pol.ID {
		t.Fatalf("grup oturumu: %+v %q %v", d, name, err)
	}
	if _, name, _ := s.Effective(ctx, ip, nil); name == "Muhasebe" {
		t.Error("oturumsuz IP varsayılan politikaya düşmeli")
	}
	if n := lists.opened.Load(); n != 0 {
		t.Errorf("Effective %d liste açtı", n)
	}
	// Simülasyon (domain kararı) listeleri kullanmaya devam eder.
	if _, err := s.sim.snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if lists.opened.Load() == 0 {
		t.Error("simülasyon snapshot'ı listeyi okumalı")
	}
}
