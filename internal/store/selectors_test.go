package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/a1is3n/adfilter/internal/policy"
)

func selIn(t, v string) RuleSelectorInput { return RuleSelectorInput{Type: t, Selector: v} }

// Bir kurala birden çok seçici: normalleştirme, temsilci seçici, başka
// kurallarda geçen seçici uyarısı, snapshot ve audit.
func TestRuleSelectors(t *testing.T) {
	s, ctx := newStore(t)
	single, err := s.CreateRule(ctx, admin, RuleInput{Type: "group", Selector: "Destek", PolicyID: 1}) // eski gövde
	if err != nil {
		t.Fatal(err)
	}
	if len(single.Selectors) != 1 || single.Selectors[0].Type != "group" || single.Selectors[0].Selector != "Destek" {
		t.Fatalf("eski gövde tek seçici olmalı: %+v", single.Selectors)
	}

	r, err := s.CreateRule(ctx, admin, RuleInput{PolicyID: 1, Locked: true, Selectors: []RuleSelectorInput{
		selIn("group", " destek "), selIn("group", "Destek_Bilgi"), selIn("subnet", "10.0.5.9/24"),
		{Type: "user", Selector: "zeynep", SID: "s-1-5-21-1-2-3-1105"}},
		Type: "user", Selector: "yok-sayilir"})
	if err != nil {
		t.Fatal(err)
	}
	want := []RuleSelector{{Type: "group", Selector: "destek", AlsoIn: []uint32{single.ID}}, {Type: "group", Selector: "Destek_Bilgi"},
		{Type: "subnet", Selector: "10.0.5.0/24"}, {Type: "user", Selector: "zeynep", SID: "S-1-5-21-1-2-3-1105"}}
	if !slices.EqualFunc(r.Selectors, want, func(a, b RuleSelector) bool {
		return a.Type == b.Type && a.Selector == b.Selector && a.SID == b.SID && slices.Equal(a.AlsoIn, b.AlsoIn)
	}) {
		t.Fatalf("seçiciler:\n got %+v\nwant %+v", r.Selectors, want)
	}
	// Kilitli kuralda temsilci ilk ağ seçicisidir.
	if r.Type != "subnet" || r.Selector != "10.0.5.0/24" {
		t.Errorf("temsilci seçici: %s %s", r.Type, r.Selector)
	}

	// Liste ve tek kural uyarıyı iki yönlü gösterir.
	list, _, err := s.ListRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(list[0].Selectors[0].AlsoIn, []uint32{r.ID}) {
		t.Errorf("listede uyarı: %+v", list[0].Selectors)
	}
	if g, err := s.GetRule(ctx, single.ID); err != nil || !slices.Equal(g.Selectors[0].AlsoIn, []uint32{r.ID}) {
		t.Errorf("tek kuralda uyarı: %+v %v", g, err)
	}

	// Audit seçici listesini içerir (uyarı alanı olmadan).
	a := lastAuditFor(t, s, ctx, "create")
	if !strings.Contains(string(a.After), `"selector": "Destek_Bilgi"`) || !strings.Contains(string(a.After), `"S-1-5-21-1-2-3-1105"`) || strings.Contains(string(a.After), "also_in") {
		t.Errorf("audit: %s", a.After)
	}

	// Snapshot (düğümlere giden) tüm seçicileri taşır.
	m, err := s.LoadModel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got policy.Rule = m.Rules[r.ID]
	if len(got.Selectors) != 4 || got.Selectors[3].SID != "S-1-5-21-1-2-3-1105" || !got.Locked {
		t.Fatalf("snapshot kuralı: %+v", got)
	}

	// Güncelleme: seçici çıkarma; sürüm kontrolü korunur.
	up, err := s.UpdateRule(ctx, admin, r.ID, RuleInput{PolicyID: 1, Selectors: []RuleSelectorInput{selIn("group", "Destek_Bilgi")}}, r.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(up.Selectors) != 1 || up.Type != "group" || up.Selector != "Destek_Bilgi" || up.Locked {
		t.Fatalf("güncelleme: %+v", up)
	}
	if g, _ := s.GetRule(ctx, single.ID); len(g.Selectors[0].AlsoIn) != 0 {
		t.Errorf("çıkarılan seçicinin uyarısı kalkmalı: %+v", g.Selectors)
	}

	v := version(t, s)
	for name, in := range map[string]RuleInput{
		"aynı seçici iki kez":           {PolicyID: 1, Selectors: []RuleSelectorInput{selIn("group", "IT"), selIn("group", "it")}},
		"ip ve /32":                     {PolicyID: 1, Selectors: []RuleSelectorInput{selIn("ip", "10.0.0.1"), selIn("subnet", "10.0.0.1/32")}},
		"geçersiz ikinci":               {PolicyID: 1, Selectors: []RuleSelectorInput{selIn("group", "IT"), selIn("subnet", "10.0.0.1")}},
		"kilitli, ağ yok":               {PolicyID: 1, Locked: true, Selectors: []RuleSelectorInput{selIn("group", "IT")}},
		"eski gövde, kilitli kullanıcı": {PolicyID: 1, Locked: true, Type: "user", Selector: "ahmet"},
	} {
		if _, err := s.CreateRule(ctx, admin, in); !isValidation(err) {
			t.Errorf("%s: ValidationError bekleniyordu, got %v", name, err)
		}
	}
	if version(t, s) != v {
		t.Error("başarısız işlemler sürümü değiştirmemeli")
	}
}

// Önceki API sürümü (geri dönüşte) seçicileri bilmeden tek seçici alanlarını
// yazarsa tek seçici alanları geçerlidir.
func TestRuleSelectorsLegacyWrite(t *testing.T) {
	s, ctx := newStore(t)
	r, err := s.CreateRule(ctx, admin, RuleInput{PolicyID: 1, Selectors: []RuleSelectorInput{selIn("group", "IT"), selIn("group", "Satis")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE rules SET selector = 'Muhasebe' WHERE id = $1`, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO rules (selector_type, selector, policy_id, priority) VALUES ('user', 'veli', 1, 99)`); err != nil {
		t.Fatal(err)
	}
	list, _, err := s.ListRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := list[0].Selectors; len(got) != 1 || got[0].Selector != "Muhasebe" {
		t.Errorf("eski sürümün güncellediği kural: %+v", got)
	}
	if got := list[1].Selectors; len(got) != 1 || got[0].Type != "user" || got[0].Selector != "veli" {
		t.Errorf("eski sürümün eklediği kural: %+v", got)
	}
}

func lastAuditFor(t *testing.T, s *Store, ctx context.Context, action string) AuditEntry {
	t.Helper()
	l, err := s.ListAudit(ctx, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range l {
		if a.Action == action && a.Entity == EntityRule {
			return a
		}
	}
	t.Fatalf("%s audit kaydı yok", action)
	return AuditEntry{}
}

// Birden çok zaman aralığı: eski tek nesne gövdesi, yeni liste, temizleme,
// eski API'nin yazdığı satır.
func TestRuleSchedules(t *testing.T) {
	s, ctx := newStore(t)
	old, err := s.CreateRule(ctx, admin, RuleInput{Type: "group", Selector: "Domain Users", PolicyID: 1,
		Schedule: &policy.ScheduleText{Days: []string{"pzt"}, Start: "12:00", End: "14:00"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(old.Schedules) != 1 || old.Schedule == nil || old.Schedule.Start != "12:00" {
		t.Fatalf("eski gövde: %+v", old)
	}
	r, err := s.CreateRule(ctx, admin, RuleInput{Type: "group", Selector: "Satis", PolicyID: 1, Schedules: []policy.ScheduleText{
		{Days: []string{"pzt", "sal", "çar", "per", "cum"}, Start: "12:00", End: "14:00"},
		{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "18:00", End: "20:00"},
		{Days: []string{"cum"}, Start: "22:00", End: "02:00"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Schedules) != 3 || r.Schedule.Start != "12:00" || r.Schedules[1].Days[0] != "pzt" || r.Schedules[2].End != "02:00" {
		t.Fatalf("aralıklar: %+v", r.Schedules)
	}
	m, err := s.LoadModel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Rules[r.ID]; len(got.Scheds()) != 3 || got.Scheds()[2].Start != 22*60 {
		t.Fatalf("snapshot aralıkları: %+v", got)
	}
	if _, err := s.CreateRule(ctx, admin, RuleInput{Type: "group", Selector: "x", PolicyID: 1,
		Schedules: []policy.ScheduleText{{Start: "08:00"}, {Start: "25:00"}}}); !isValidation(err) || !strings.Contains(err.Error(), "aralığı 2") {
		t.Errorf("geçersiz ikinci aralık: %v", err)
	}
	// Boş liste zamanlamayı kaldırır.
	up, err := s.UpdateRule(ctx, admin, r.ID, RuleInput{Type: "group", Selector: "Satis", PolicyID: 1, Schedules: []policy.ScheduleText{}}, r.Version)
	if err != nil || len(up.Schedules) != 0 || up.Schedule != nil {
		t.Fatalf("temizleme: %+v %v", up, err)
	}
	// Önceki API sürümü yalnızca schedule'ı değiştirirse o geçerlidir.
	if _, err := s.pool.Exec(ctx, `UPDATE rules SET schedule = '{"start": 600, "end": 660}' WHERE id = $1`, old.ID); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetRule(ctx, old.ID); len(g.Schedules) != 1 || g.Schedules[0].Start != "10:00" {
		t.Errorf("eski sürümün yazdığı zamanlama: %+v", g.Schedules)
	}
}
