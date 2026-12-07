package report

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/logdb"
)

type fakeSource struct{}

func (fakeSource) Totals(context.Context, logdb.Range) (logdb.Totals, error) {
	return logdb.Totals{Queries: 1234567, Blocked: 1234, AvgLatencyMS: 2.5, Users: 300, Clients: 320}, nil
}
func (fakeSource) Categories(context.Context, logdb.Range) ([]logdb.CategoryCount, error) {
	return []logdb.CategoryCount{{Category: "adult", Blocked: 900, Users: 12, Clients: 13}}, nil
}
func (fakeSource) TopBlocked(context.Context, logdb.Range, int) ([]logdb.DomainCount, error) {
	return []logdb.DomainCount{{Domain: "=cmd.example", Category: "adult", Blocked: 5}}, nil
}
func (fakeSource) Groups(context.Context, logdb.Range) ([]logdb.GroupCount, error) {
	return []logdb.GroupCount{{Group: "Muhasebe", Queries: 10, Blocked: 3, BlockedPct: 33.33, Users: 2, TopCategory: "adult"},
		{Group: "", Queries: 1}}, nil
}
func (fakeSource) Users(context.Context, logdb.Range, int) ([]logdb.UserCount, error) {
	return []logdb.UserCount{{Username: "ahmet", Group: "Muhasebe", Queries: 10, Blocked: 3, BlockedPct: 33.33}}, nil
}

func TestCSV(t *testing.T) {
	r := logdb.Range{From: time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)}
	tb, err := Build(context.Background(), fakeSource{}, KindGroups, r, 0, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := "\uFEFFGrup;Toplam sorgu;Engellenen;Engel oranı (%);Kullanıcı sayısı;En çok engellenen kategori\r\n" +
		"Muhasebe;10;3;33,33;2;adult\r\n(grup kuralı yok);1;0;0,00;0;\r\n"
	if got := string(tb.CSV()); got != want {
		t.Errorf("CSV:\n%q\n%q", got, want)
	}
	tb, _ = Build(context.Background(), fakeSource{}, KindDomains, r, 0, Options{})
	if !strings.Contains(string(tb.CSV()), "'=cmd.example;adult") {
		t.Errorf("formül enjeksiyonu: %q", tb.CSV())
	}
	if FileName(KindUsers, r) != "adfilter-users-20261012-20261019.csv" {
		t.Error(FileName(KindUsers, r))
	}
	if _, err := Build(context.Background(), fakeSource{}, "yok", r, 0, Options{}); err == nil {
		t.Error("bilinmeyen tür reddedilmeli")
	}
}

func TestSummary(t *testing.T) {
	r := logdb.Range{From: time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)}
	text, atts, err := Summary(context.Background(), fakeSource{}, r, SummaryOptions{Title: "Haftalık rapor"})
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 3 || strings.Contains(text, "ahmet") || !strings.Contains(text, "1.234.567") ||
		!strings.Contains(text, "kullanıcı adı içermez") {
		t.Errorf("kullanıcısız özet:\n%s\n%d ek", text, len(atts))
	}
	for _, a := range atts {
		if strings.Contains(string(a.Data), "ahmet") {
			t.Errorf("%s kullanıcı adı içermemeli", a.Name)
		}
	}
	text, atts, _ = Summary(context.Background(), fakeSource{}, r, SummaryOptions{Title: "Haftalık rapor", IncludeUsers: true})
	if len(atts) != 4 || !strings.Contains(text, "ahmet") {
		t.Errorf("kullanıcılı özet:\n%s", text)
	}
}

// RADIUS kişileri: ekran ve e-postada "Ad Soyad (*******1234)", CSV
// indirmede (Full) tam kullanıcı adı ve ayrı "Ad Soyad" sütunu.
func TestUsersNames(t *testing.T) {
	r := logdb.Range{From: time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)}
	names := func(ctx context.Context, us []string) (map[string]Name, error) {
		return map[string]Name{"ahmet": {Shown: "*hmet", Display: "Ahmet Kaya", Person: 7}}, nil
	}
	tb, err := Build(context.Background(), fakeSource{}, KindUsers, r, 0, Options{Names: names})
	if err != nil {
		t.Fatal(err)
	}
	raw := tb.Raw.([]logdb.UserCount)
	if tb.Rows[0][0] != "Ahmet Kaya (*hmet)" || raw[0].Username != "*hmet" || raw[0].DisplayName != "Ahmet Kaya" || raw[0].Person != 7 {
		t.Errorf("maskeli: %v %+v", tb.Rows[0], raw[0])
	}
	tb, _ = Build(context.Background(), fakeSource{}, KindUsers, r, 0, Options{Names: names, Full: true})
	if tb.Header[1] != "Ad Soyad" || tb.Rows[0][0] != "ahmet" || tb.Rows[0][1] != "Ahmet Kaya" {
		t.Errorf("tam: %v %v", tb.Header, tb.Rows[0])
	}
}
