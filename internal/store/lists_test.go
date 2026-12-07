package store

import (
	"slices"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/filter"
)

func TestListEntries(t *testing.T) {
	s, ctx := newStore(t)
	now := time.Date(2026, 10, 18, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	pilot, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "Pilot"})
	if err != nil {
		t.Fatal(err)
	}
	strict, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "Kisitli", AllowlistOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	add := func(in ListEntryInput) *ListEntry {
		t.Helper()
		e, err := s.CreateListEntry(ctx, admin, in)
		if err != nil {
			t.Fatalf("%+v: %v", in, err)
		}
		return e
	}
	all := add(ListEntryInput{Kind: ListAllow, Domain: "Teams.Microsoft.com", Note: " Teams "})
	if all.Scope != ScopeAll || all.Domain != "teams.microsoft.com" || all.Note != "Teams" || all.CreatedBy != admin.Name ||
		all.ScopeText != "tüm politikalar" {
		t.Fatalf("varsayılan kapsam/normalleştirme: %+v", all)
	}
	except := add(ListEntryInput{Kind: ListAllow, Domain: "haber.example", Scope: ScopeAllExceptAllowlistOnly})
	two := add(ListEntryInput{Kind: ListBlock, Domain: "oyun.example", Scope: ScopePolicies, PolicyIDs: []uint32{strict.ID, pilot.ID, pilot.ID}})
	if !slices.Equal(two.PolicyIDs, []uint32{pilot.ID, strict.ID}) || two.ScopeText != "Pilot, Kisitli" {
		t.Fatalf("politika kapsamı: %+v", two)
	}
	exp := now.Add(7 * 24 * time.Hour)
	temp := add(ListEntryInput{Kind: ListAllow, Domain: "gecici.example", Scope: ScopePolicies, PolicyIDs: []uint32{pilot.ID}, ExpiresAt: &exp})

	// Geçersiz girdiler ve aynı kapsamda tekrar/çakışma.
	past := now.Add(-time.Minute)
	for name, in := range map[string]ListEntryInput{
		"tip":           {Kind: "deny", Domain: "x.example"},
		"domain":        {Kind: ListAllow, Domain: "a..b"},
		"kapsam":        {Kind: ListAllow, Domain: "x.example", Scope: "some"},
		"boş politika":  {Kind: ListAllow, Domain: "x.example", Scope: ScopePolicies},
		"tümüyle id":    {Kind: ListAllow, Domain: "x.example", PolicyIDs: []uint32{pilot.ID}},
		"olmayan":       {Kind: ListAllow, Domain: "x.example", Scope: ScopePolicies, PolicyIDs: []uint32{999}},
		"geçmiş tarih":  {Kind: ListAllow, Domain: "x.example", ExpiresAt: &past},
		"tekrar":        {Kind: ListAllow, Domain: "teams.microsoft.com"},
		"ters tip aynı": {Kind: ListBlock, Domain: "teams.microsoft.com"},
	} {
		_, err := s.CreateListEntry(ctx, admin, in)
		if !isValidation(err) && !isConflict(err) {
			t.Errorf("%s: doğrulama/çakışma hatası beklendi: %v", name, err)
		}
	}
	// Farklı kapsamda aynı domain eklenebilir (dar kapsam kazanır).
	narrow := add(ListEntryInput{Kind: ListBlock, Domain: "teams.microsoft.com", Scope: ScopePolicies, PolicyIDs: []uint32{pilot.ID}})

	m, err := s.LoadModel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(p filter.Policy) (out []uint32) {
		for _, e := range p.Entries {
			out = append(out, e.ID)
		}
		return out
	}
	if got := ids(m.Policies[1]); !slices.Equal(got, []uint32{all.ID, except.ID}) {
		t.Errorf("varsayılan politika girdileri: %v", got)
	}
	if got := ids(m.Policies[pilot.ID]); !slices.Equal(got, []uint32{all.ID, except.ID, two.ID, temp.ID, narrow.ID}) {
		t.Errorf("Pilot girdileri: %v", got)
	}
	// Yalnızca beyaz liste politikası "hariç" kapsamını almaz.
	if got := ids(m.Policies[strict.ID]); !slices.Equal(got, []uint32{all.ID, two.ID}) {
		t.Errorf("Kisitli girdileri: %v", got)
	}
	for _, e := range m.Policies[pilot.ID].Entries {
		want := map[uint32]uint32{all.ID: filter.WidthAll, except.ID: filter.WidthAllExceptAllowlistOnly, two.ID: 2, temp.ID: 1, narrow.ID: 1}[e.ID]
		if e.Width != want {
			t.Errorf("girdi %d genişliği %d, beklenen %d", e.ID, e.Width, want)
		}
	}

	// Güncelleme: kapsam değişince eski ve yeni politikalar günlüğe girer.
	v := version(t, s)
	before, upd, err := s.UpdateListEntry(ctx, admin, two.ID, ListEntryInput{Kind: ListBlock, Domain: "oyun.example",
		Scope: ScopePolicies, PolicyIDs: []uint32{strict.ID}}, two.Version)
	if err != nil || before.ScopeText != "Pilot, Kisitli" || upd.ScopeText != "Kisitli" || upd.Version != two.Version+1 {
		t.Fatalf("güncelleme: %+v %+v %v", before, upd, err)
	}
	d, err := s.Changes(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	var changed []uint32
	for _, p := range d.Policies {
		changed = append(changed, p.ID)
	}
	slices.Sort(changed)
	if !slices.Equal(changed, []uint32{pilot.ID, strict.ID}) {
		t.Errorf("güncellemede değişen politikalar: %v", changed)
	}
	if _, _, err := s.UpdateListEntry(ctx, admin, two.ID, ListEntryInput{Kind: ListBlock, Domain: "oyun.example"}, two.Version); err != ErrVersionConflict {
		t.Errorf("eski sürüm: %v", err)
	}

	// Süre dolumu: girdi snapshot'tan düşer, kayıt "expired" olarak kalır.
	if es, err := s.ExpireListEntries(ctx); err != nil || len(es) != 0 {
		t.Fatalf("erken süre dolumu: %v %v", es, err)
	}
	now = exp.Add(time.Second)
	v = version(t, s)
	es, err := s.ExpireListEntries(ctx)
	if err != nil || len(es) != 1 || es[0].ID != temp.ID || !es[0].Expired {
		t.Fatalf("süre dolumu: %+v %v", es, err)
	}
	if version(t, s) != v+1 {
		t.Errorf("süre dolumu yalnızca Pilot'u güncellemeli: %d -> %d", v, version(t, s))
	}
	if es, _ := s.ExpireListEntries(ctx); len(es) != 0 {
		t.Errorf("süre dolumu bir kez işlenmeli: %v", es)
	}
	m, _ = s.LoadModel(ctx)
	if slices.Contains(ids(m.Policies[pilot.ID]), temp.ID) {
		t.Error("süresi dolan girdi snapshot'ta kalmamalı")
	}
	got, _ := s.GetListEntry(ctx, temp.ID)
	if got == nil || !got.Expired {
		t.Errorf("süresi dolan kayıt görünmeli: %+v", got)
	}
	// Yeni bitiş tarihiyle yeniden etkinleşir.
	later := now.Add(time.Hour)
	if _, e, err := s.UpdateListEntry(ctx, admin, temp.ID, ListEntryInput{Kind: ListAllow, Domain: "gecici.example",
		Scope: ScopePolicies, PolicyIDs: []uint32{pilot.ID}, ExpiresAt: &later}, 0); err != nil || e.Expired {
		t.Fatalf("yeniden etkinleştirme: %+v %v", e, err)
	}

	// Politika silinince yalnızca ona uygulanan girdiler de silinir.
	if err := s.DeletePolicy(ctx, admin, strict.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetListEntry(ctx, two.ID); err != ErrNotFound {
		t.Errorf("politikasız girdi silinmeli: %v", err)
	}
	if _, err := s.GetListEntry(ctx, all.ID); err != nil {
		t.Errorf("tüm politikalar girdisi kalmalı: %v", err)
	}

	if _, err := s.DeleteListEntry(ctx, admin, narrow.ID); err != nil {
		t.Fatal(err)
	}
	audit, err := s.ListAudit(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, a := range audit {
		if a.Entity == EntityListEntry {
			actions[a.Action]++
		}
	}
	if actions["create"] != 5 || actions["update"] != 2 || actions["expire"] != 1 || actions["delete"] != 2 {
		t.Errorf("audit: %v", actions)
	}
}
