package api

import (
	"slices"
	"testing"

	"github.com/a1is3n/adfilter/internal/store"
)

func TestParsePersonQuery(t *testing.T) {
	for _, c := range []struct {
		in        string
		name      []string
		last4     string
		plain, ok bool
	}{
		{"mehmet", []string{"mehmet"}, "", true, true},
		{"MEHMET DEMİR", []string{"MEHMET", "DEMİR"}, "", true, true},
		{"ahmet", []string{"ahmet"}, "", true, true},
		{"4471", nil, "4471", true, true},
		{"*******4471", nil, "4471", false, true},
		{"**Y345", nil, "Y345", false, true}, // katlama store'da
		{"MEHMET DEMİR (*******4471)", []string{"MEHMET", "DEMİR"}, "4471", false, true},
		{"Ayşe Yılmaz ( *******8901 )", []string{"Ayşe", "Yılmaz"}, "8901", false, true},
		{"Kısa Ad (****)", []string{"Kısa", "Ad"}, "", false, true},
		{"(*******4471)", nil, "4471", false, true},
		{"Ad (**12)", nil, "", false, false}, // maske hep son 4'ü gösterir
		// Tam kullanıcı adları ve AD biçimleri: bugünkü davranış.
		{"12345678901", nil, "", false, false},
		{"y12345", nil, "", false, false},
		{"709", nil, "", false, false},
		{`EXAMPLE\ahmet`, nil, "", false, false},
		{"ahmet@example.internal", nil, "", false, false},
		{"a b c d e f g", []string{"a", "b", "c", "d", "e", "f", "g"}, "", true, true}, // parseLogQuery 5'ten fazlasını reddeder
	} {
		q, plain, ok := parsePersonQuery(c.in)
		if ok != c.ok || plain != c.plain || q.Last4 != c.last4 || !slices.Equal(q.Name, c.name) {
			t.Errorf("%q: %+v plain=%v ok=%v", c.in, q, plain, ok)
		}
	}
	// Panelin gösterdiği metin kendi maskesinden geri ayrıştırılabilir.
	if q, _, ok := parsePersonQuery("Ad Soyad (" + store.MaskUsername("12345674471") + ")"); !ok || q.Last4 != "4471" {
		t.Errorf("panel metni: %+v %v", q, ok)
	}
}
