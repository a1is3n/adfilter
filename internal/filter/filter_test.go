package filter

import (
	"strings"
	"testing"

	"github.com/a1is3n/adfilter/internal/domain"
)

func testIndex(t *testing.T) *domain.Index {
	t.Helper()
	b := domain.NewBuilder()
	for cat, ds := range map[string][]string{
		"adult":           {"adult.example"},
		"social":          {"social.example", "cdn.social.example"},
		CategoryDoHBypass: BuiltinCategories[CategoryDoHBypass],
	} {
		id, err := b.Category(cat)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds {
			b.Add(id, d)
		}
	}
	return b.Build()
}

func TestEvaluate(t *testing.T) {
	idx := testIndex(t)
	p, err := Compile(Policy{
		ID:                5,
		Name:              "Personel",
		BlockedCategories: []string{"adult", "Social", CategoryDoHBypass},
		Whitelist:         []string{"cdn.social.example", "ok.blocked.example"},
		Blacklist:         []string{"blocked.example"},
		BlockResponse:     RespZeroIP,
	}, idx, nil)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		q       string
		action  Action
		kind    MatchKind
		cat     string
		matched string
		resp    BlockResponse
	}{
		{"www.adult.example", Block, MatchCategory, "adult", "adult.example", RespZeroIP},
		{"social.example", Block, MatchCategory, "social", "social.example", RespZeroIP},
		{"img.cdn.social.example", Allow, MatchWhitelist, "", "cdn.social.example", ""},
		{"blocked.example", Block, MatchBlacklist, CategoryCustomBlacklist, "blocked.example", RespZeroIP},
		{"a.ok.blocked.example", Allow, MatchWhitelist, "", "ok.blocked.example", ""},
		{"dns.google", Block, MatchCategory, CategoryDoHBypass, "dns.google", RespZeroIP},
		{"use-application-dns.net", Block, MatchCanary, CategoryCanary, CanaryDomain, RespNXDomain},
		{"x.use-application-dns.net", Block, MatchCanary, CategoryCanary, CanaryDomain, RespNXDomain},
		{"example.org", Allow, MatchNone, "", "", ""},
	}
	for _, c := range cases {
		v := p.Evaluate(c.q)
		if v.Action != c.action || v.Kind != c.kind || v.Category != c.cat || v.Matched != c.matched || v.Response != c.resp {
			t.Errorf("%s: got %+v", c.q, v)
		}
	}
}

func TestCanaryOverridesWhitelist(t *testing.T) {
	p, err := Compile(Policy{ID: 1, Whitelist: []string{"use-application-dns.net"}}, testIndex(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := p.Evaluate(CanaryDomain); v.Action != Block || v.Response != RespNXDomain {
		t.Fatalf("canary her zaman NXDOMAIN olmalı: %+v", v)
	}
}

func TestCompileDefaultsAndErrors(t *testing.T) {
	idx := testIndex(t)
	p, err := Compile(Policy{ID: 1, Blacklist: []string{"x.example"}}, idx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.BlockResponse != RespNXDomain {
		t.Fatalf("varsayılan cevap NXDOMAIN olmalı, got %q", p.BlockResponse)
	}

	_, err = Compile(Policy{ID: 2, Name: "Bozuk", BlockedCategories: []string{"yok"},
		Blacklist: []string{"a..b"}, BlockResponse: "redirect"}, idx, nil)
	if err == nil {
		t.Fatal("hata bekleniyordu")
	}
	for _, want := range []string{"politika 2", "yok", "kara liste", "redirect"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("hata %q içermeli: %v", want, err)
		}
	}
}

func TestAllowAllPolicy(t *testing.T) {
	p, err := Compile(Policy{ID: 1}, testIndex(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := p.Evaluate("adult.example"); v.Action != Allow {
		t.Fatalf("kategori seçilmemişse izin verilmeli: %+v", v)
	}
}

func TestBuiltinDomainsValid(t *testing.T) {
	for cat, ds := range BuiltinCategories {
		for _, d := range ds {
			if n, ok := domain.ParseListEntry(d); !ok || n != d {
				t.Errorf("%s: geçersiz veya normalleştirilmemiş domain %q", cat, d)
			}
		}
	}
}

// Kategori bazında engelleme cevabı politikadaki tipi o kategori için ezer.
func TestCategoryBlockResponse(t *testing.T) {
	p, err := Compile(Policy{ID: 1, BlockedCategories: []string{"adult", "social"}, Blacklist: []string{"kara.example"},
		BlockResponse: RespBlockPage}, testIndex(t), map[string]BlockResponse{"social": RespZeroIP})
	if err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]BlockResponse{
		"cdn.social.example": RespZeroIP,    // kategori ayarı
		"adult.example":      RespBlockPage, // politikadaki
		"kara.example":       RespBlockPage, // kara liste: politikadaki
	} {
		if v := p.Evaluate(q); v.Action != Block || v.Response != want {
			t.Errorf("%s: %+v, beklenen %s", q, v, want)
		}
	}
	if v := p.Evaluate("use-application-dns.net"); v.Response != RespNXDomain {
		t.Errorf("canary her zaman NXDOMAIN: %+v", v)
	}
}

func TestAllowlistOnly(t *testing.T) {
	p, err := Compile(Policy{ID: 1, AllowlistOnly: true, Whitelist: []string{"windowsupdate.com", "www.google.com"},
		Blacklist: []string{"x.example"}, SafeSearch: true, BlockResponse: RespZeroIP}, testIndex(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		q    string
		want Verdict
	}{
		{"windowsupdate.com", Verdict{Action: Allow, Kind: MatchWhitelist, Matched: "windowsupdate.com"}},
		{"dl.windowsupdate.com", Verdict{Action: Allow, Kind: MatchWhitelist, Matched: "windowsupdate.com"}},
		{"www.google.com", Verdict{Action: Allow, Kind: MatchSafeSearch, Matched: "forcesafesearch.google.com"}},
		{"example.org", Verdict{Action: Block, Kind: MatchNotAllowlisted, Category: CategoryNotAllowlisted, Response: RespZeroIP}},
		{"x.example", Verdict{Action: Block, Kind: MatchNotAllowlisted, Category: CategoryNotAllowlisted, Response: RespZeroIP}},
		{"adult.example", Verdict{Action: Block, Kind: MatchNotAllowlisted, Category: CategoryNotAllowlisted, Response: RespZeroIP}},
		{CanaryDomain, Verdict{Action: Block, Kind: MatchCanary, Category: CategoryCanary, Matched: CanaryDomain, Response: RespNXDomain}},
	} {
		if got := p.Evaluate(c.q); got != c.want {
			t.Errorf("%s: %+v, beklenen %+v", c.q, got, c.want)
		}
	}
}

// Merkezi liste girdileri: aynı ada beyaz ve kara girdi uyarsa dar kapsamlı
// olan kazanır, eşitse beyaz; karar girdiyi taşır.
func TestListEntryScope(t *testing.T) {
	idx := testIndex(t)
	c, err := Compile(Policy{ID: 1, Name: "Pilot", BlockedCategories: []string{"social"},
		Whitelist: []string{"yaml.example"},
		Entries: []ListEntry{
			{ID: 1, Allow: true, Domain: "Site.Example", Width: WidthAll, Scope: "tüm politikalar"},
			{ID: 2, Allow: false, Domain: "site.example", Width: 2, Scope: "Pilot, Kisitli"},
			{ID: 3, Allow: true, Domain: "*.esit.example", Width: 1},
			{ID: 4, Allow: false, Domain: "esit.example", Width: 1},
			{ID: 5, Allow: true, Domain: "social.example", Width: WidthAllExceptAllowlistOnly},
			{ID: 6, Allow: false, Domain: "genis.example", Width: WidthAll},
			{ID: 7, Allow: true, Domain: "ic.genis.example", Width: 3},
			{ID: 8, Allow: true, Domain: "site.example", Width: 1},
		}}, idx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		q     string
		act   Action
		kind  MatchKind
		entry uint32
	}{
		{"www.site.example", Allow, MatchWhitelist, 8},   // aynı domainde en dar girdi (8, genişlik 1) kara girdiyi (2) ezer
		{"esit.example", Block, MatchBlacklist, 4},       // aynı ad, eşit genişlik: kara
		{"social.example", Allow, MatchWhitelist, 5},     // beyaz kategoriyi ezer
		{"x.genis.example", Block, MatchBlacklist, 6},    // yalnızca kara
		{"ic.genis.example", Allow, MatchWhitelist, 7},   // dar beyaz geniş karayı ezer
		{"a.yaml.example", Allow, MatchWhitelist, 0},     // statik liste: girdi yok
		{"cdn.social.example", Allow, MatchWhitelist, 5}, // alt alanlar dahil
	} {
		v := c.Evaluate(tc.q)
		var id uint32
		if v.Entry != nil {
			id = v.Entry.ID
		}
		if v.Action != tc.act || v.Kind != tc.kind || id != tc.entry {
			t.Errorf("%s: %v %s girdi %d, beklenen %v %s %d", tc.q, v.Action, v.Kind, id, tc.act, tc.kind, tc.entry)
		}
	}

	// Çakışma önceliği: belirli ad > dar kapsam > kara.
	c, err = Compile(Policy{ID: 3, Name: "Genel", BlockResponse: RespZeroIP, Entries: []ListEntry{
		{ID: 1, Allow: true, Domain: "kurum.example", Width: WidthAll},
		{ID: 2, Allow: false, Domain: "takip.kurum.example", Width: WidthAll},
		{ID: 3, Allow: false, Domain: "ornek.com", Width: 1},
		{ID: 4, Allow: true, Domain: "destek.ornek.com", Width: WidthAll},
		{ID: 5, Allow: true, Domain: "dar.example", Width: 1},
		{ID: 6, Allow: false, Domain: "dar.example", Width: WidthAll},
		{ID: 7, Allow: true, Domain: "genis.example", Width: WidthAll},
		{ID: 8, Allow: false, Domain: "genis.example", Width: 1},
		{ID: 9, Allow: true, Domain: "ayni.example", Width: 2},
		{ID: 10, Allow: false, Domain: "*.ayni.example", Width: 2},
		{ID: 11, Allow: true, Domain: "*.yildiz.example", Width: WidthAll},
		{ID: 12, Allow: false, Domain: "alt.yildiz.example", Width: WidthAll},
	}}, idx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		q       string
		act     Action
		kind    MatchKind
		matched string
		entry   uint32
	}{
		{"takip.kurum.example", Block, MatchBlacklist, "takip.kurum.example", 2},   // geniş beyaz üst ad + kara alt ad: belirli ad kazanır
		{"x.takip.kurum.example", Block, MatchBlacklist, "takip.kurum.example", 2}, // alt alanları da
		{"www.kurum.example", Allow, MatchWhitelist, "kurum.example", 1},           // yalnızca beyaz uyar
		{"destek.ornek.com", Allow, MatchWhitelist, "destek.ornek.com", 4},         // dar kara üst ad + geniş beyaz alt ad: belirli ad kazanır
		{"www.ornek.com", Block, MatchBlacklist, "ornek.com", 3},
		{"dar.example", Allow, MatchWhitelist, "dar.example", 5},                // aynı ad: dar beyaz, geniş kara → beyaz
		{"genis.example", Block, MatchBlacklist, "genis.example", 8},            // aynı ad: geniş beyaz, dar kara → kara
		{"a.ayni.example", Block, MatchBlacklist, "ayni.example", 10},           // aynı ad ("*.x" yazımı), aynı kapsam → kara
		{"alt.yildiz.example", Block, MatchBlacklist, "alt.yildiz.example", 12}, // "*.x" beyaz üst ad + kara alt ad → kara
		{"b.yildiz.example", Allow, MatchWhitelist, "yildiz.example", 11},
	} {
		v := c.Evaluate(tc.q)
		var id uint32
		if v.Entry != nil {
			id = v.Entry.ID
		}
		if v.Action != tc.act || v.Kind != tc.kind || v.Matched != tc.matched || id != tc.entry {
			t.Errorf("%s: %v %s %q girdi %d, beklenen %v %s %q %d", tc.q, v.Action, v.Kind, v.Matched, id,
				tc.act, tc.kind, tc.matched, tc.entry)
		}
		if tc.act == Block && v.Response != RespZeroIP {
			t.Errorf("%s: kara kazandığında politikanın cevabı verilmeli: %q", tc.q, v.Response)
		}
	}

	// Yalnızca beyaz liste: beyaz üst alan + kara alt alan → kara listeden
	// engel; beyaz alt alan + kara üst alan → izin; beyazı olmayan ad →
	// not_allowlisted.
	c, err = Compile(Policy{ID: 2, AllowlistOnly: true, BlockResponse: RespZeroIP, Entries: []ListEntry{
		{ID: 1, Allow: true, Domain: "site.example", Width: WidthAll},
		{ID: 2, Allow: false, Domain: "kotu.site.example", Width: WidthAll},
		{ID: 3, Allow: false, Domain: "baska.example", Width: 1},
		{ID: 4, Allow: false, Domain: "kara.example", Width: 1},
		{ID: 5, Allow: true, Domain: "iyi.kara.example", Width: WidthAll},
	}}, idx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := c.Evaluate("kotu.site.example"); v.Kind != MatchBlacklist || v.Entry.ID != 2 || v.Response != RespZeroIP {
		t.Errorf("yalnızca beyaz liste, beyaz üst alan + kara alt alan: %+v", v)
	}
	if v := c.Evaluate("iyi.kara.example"); v.Kind != MatchWhitelist || v.Entry.ID != 5 {
		t.Errorf("yalnızca beyaz liste, beyaz alt alan + kara üst alan: %+v", v)
	}
	if v := c.Evaluate("baska.example"); v.Kind != MatchNotAllowlisted {
		t.Errorf("yalnızca beyaz listede beyazı olmayan ad (kara girdi olsa da) not_allowlisted: %+v", v)
	}
}
