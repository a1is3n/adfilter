package domain

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"Example.COM.": "example.com",
		"example.com":  "example.com",
		"a.b.c":        "a.b.c",
		"com":          "com",
	}
	for in, want := range cases {
		if got, ok := Normalize(in); !ok || got != want {
			t.Errorf("Normalize(%q)=%q,%v want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", ".", "a..b", ".a", strings.Repeat("a", 254)} {
		if _, ok := Normalize(bad); ok {
			t.Errorf("Normalize(%q) geçersiz olmalı", bad)
		}
	}
}

func TestParseListEntry(t *testing.T) {
	cases := map[string]string{
		"example.com":                 "example.com",
		"  Example.com  # yorum":      "example.com",
		"*.ads.example.com":           "ads.example.com",
		"||tracker.example^":          "tracker.example",
		"0.0.0.0 bad.example":         "bad.example",
		"127.0.0.1\tbad2.example # x": "bad2.example",
		".leading.example":            "leading.example",
	}
	for in, want := range cases {
		if got, ok := ParseListEntry(in); !ok || got != want {
			t.Errorf("ParseListEntry(%q)=%q,%v want %q", in, got, ok, want)
		}
	}
	for _, skip := range []string{"", "# yorum", "! adblock yorum", "127.0.0.1 localhost", "http://x.com/a", "a..b", "0.0.0.0"} {
		if d, ok := ParseListEntry(skip); ok {
			t.Errorf("ParseListEntry(%q) atlanmalı, got %q", skip, d)
		}
	}
}

func TestReadList(t *testing.T) {
	in := "# başlık\nexample.com\n\n0.0.0.0 ads.example\n||x.example^\ngarbage line with spaces too many\n"
	var got []string
	if err := ReadList(strings.NewReader(in), func(d string) { got = append(got, d) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "ads.example", "x.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSetMatch(t *testing.T) {
	s, err := NewSet("example.com", "*.Ads.net", "sub.only.org")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		q, matched string
		ok         bool
	}{
		{"example.com", "example.com", true},
		{"www.example.com", "example.com", true},
		{"a.b.c.example.com", "example.com", true},
		{"notexample.com", "", false}, // etiket sınırı: suffix string eşleşmesi değil
		{"example.com.tr", "", false},
		{"x.ads.net", "ads.net", true},
		{"ads.net", "ads.net", true},
		{"only.org", "", false}, // üst domain eşleşmez
		{"a.sub.only.org", "sub.only.org", true},
		{"com", "", false},
	}
	for _, c := range cases {
		m, ok := s.Match(c.q)
		if ok != c.ok || m != c.matched {
			t.Errorf("Match(%q)=%q,%v want %q,%v", c.q, m, ok, c.matched, c.ok)
		}
	}
	var nilSet *Set
	if _, ok := nilSet.Match("example.com"); ok || nilSet.Len() != 0 {
		t.Error("nil küme hiçbir şeyle eşleşmemeli")
	}
}

func TestSetMostSpecific(t *testing.T) {
	s, _ := NewSet("example.com", "a.example.com")
	if m, _ := s.Match("x.a.example.com"); m != "a.example.com" {
		t.Fatalf("en spesifik giriş dönmeli, got %q", m)
	}
}

func TestNewSetErrors(t *testing.T) {
	s, err := NewSet("ok.com", "bad..com", "")
	if err == nil {
		t.Fatal("geçersiz girişler hata vermeli")
	}
	if s.Len() != 1 {
		t.Fatalf("geçerli girişler yine eklenmeli, len=%d", s.Len())
	}
}

func buildIndex(t testing.TB, data map[string][]string) *Index {
	t.Helper()
	b := NewBuilder()
	for cat, ds := range data {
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

func TestIndexMatch(t *testing.T) {
	x := buildIndex(t, map[string][]string{
		"adult":    {"adult.example", "shared.example"},
		"gambling": {"bet.example", "shared.example", "sub.adult.example"},
		"social":   {"social.example"},
	})
	blockAdult, unk := x.Set([]string{"Adult"})
	if len(unk) != 0 {
		t.Fatal(unk)
	}
	blockGambling, _ := x.Set([]string{"gambling"})
	blockBoth, _ := x.Set([]string{"adult", "gambling"})

	cases := []struct {
		q       string
		blocked *CategorySet
		matched string
		cat     string
		ok      bool
	}{
		{"www.adult.example", &blockAdult, "adult.example", "adult", true},
		{"www.adult.example", &blockGambling, "", "", false},
		{"x.sub.adult.example", &blockGambling, "sub.adult.example", "gambling", true},
		{"x.sub.adult.example", &blockAdult, "adult.example", "adult", true},
		{"x.sub.adult.example", &blockBoth, "sub.adult.example", "gambling", true}, // en spesifik domain
		{"shared.example", &blockGambling, "shared.example", "gambling", true},
		{"shared.example", &blockAdult, "shared.example", "adult", true},
		{"social.example", &blockBoth, "", "", false},
		{"unknown.example", &blockBoth, "", "", false},
	}
	for _, c := range cases {
		m, cat, ok := x.Match(c.q, c.blocked)
		if ok != c.ok || m != c.matched || cat != c.cat {
			t.Errorf("Match(%q)=%q,%q,%v want %q,%q,%v", c.q, m, cat, ok, c.matched, c.cat, c.ok)
		}
	}
	if _, unk := x.Set([]string{"yok"}); len(unk) != 1 {
		t.Error("bilinmeyen kategori raporlanmalı")
	}
	if got := x.Lookup("x.sub.adult.example"); !slices.Equal(got, []string{"gambling", "adult"}) {
		t.Errorf("Lookup got %v", got)
	}
	var empty CategorySet
	if _, _, ok := x.Match("adult.example", &empty); ok {
		t.Error("boş engel kümesi eşleşmemeli")
	}
}

func TestIndexComboSharing(t *testing.T) {
	b := NewBuilder()
	a, _ := b.Category("a")
	c, _ := b.Category("c")
	for i := 0; i < 1000; i++ {
		d := fmt.Sprintf("d%d.example", i)
		b.Add(a, d)
		b.Add(c, d)
		b.Add(c, d) // tekrar eklemek etkisiz
	}
	x := b.Build()
	if x.Len() != 1000 || len(x.combos) != 1 { // yalnızca {a,c}
		t.Fatalf("len=%d combos=%d", x.Len(), len(x.combos))
	}
}

func TestCategoryLimit(t *testing.T) {
	b := NewBuilder()
	for i := 0; i < MaxCategories; i++ {
		if _, err := b.Category(fmt.Sprint("c", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Category("fazla"); err == nil {
		t.Fatal("limit aşımı hata vermeli")
	}
	if id, err := b.Category("C0"); err != nil || id != 0 {
		t.Fatal("var olan kategori limitten etkilenmemeli")
	}
}

func BenchmarkIndexMatch(b *testing.B) {
	bld := NewBuilder()
	id, _ := bld.Category("big")
	for i := 0; i < 500_000; i++ {
		bld.Add(id, fmt.Sprintf("host%d.example%d.com", i, i%1000))
	}
	x := bld.Build()
	cs, _ := x.Set([]string{"big"})
	q := "a.b.c.www.nomatch.example.org"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		x.Match(q, &cs)
	}
}

// BenchmarkIndexLookupSet: sorgu logu için tüm kategoriler (eşleşmeyen ad;
// her üst domain aranır).
func BenchmarkIndexLookupSet(b *testing.B) {
	bld := NewBuilder()
	id, _ := bld.Category("big")
	for i := 0; i < 500_000; i++ {
		bld.Add(id, fmt.Sprintf("host%d.example%d.com", i, i%1000))
	}
	x := bld.Build()
	q := "a.b.c.www.nomatch.example.org"
	b.ReportAllocs()
	for b.Loop() {
		x.LookupSet(q)
	}
}
