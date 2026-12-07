package logdb

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/querylog"
	"github.com/a1is3n/adfilter/internal/testch"
)

// TestStats özet tablolarından dashboard ve rapor sorgularını denetler. Diğer
// testlerin verisiyle karışmasın diye gelecekte rastgele bir gün kullanılır
// (özet tablolarında düğüm sütunu yok).
func TestStats(t *testing.T) {
	ch := testch.Get(t)
	ctx := context.Background()
	db := New(ch.API(t))
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ist, _ := time.LoadLocation("Europe/Istanbul")
	day := time.Date(2031, 1, 1, 0, 0, 0, 0, ist).AddDate(0, 0, rand.IntN(3000))
	h0 := day.Add(10 * time.Hour) // 10:00
	ip := netip.MustParseAddr
	e := func(ts time.Time, addr, user, grp, q string, cat string) querylog.Entry {
		return querylog.Entry{TS: ts, ClientIP: ip(addr), Username: user, Group: grp, QName: q, QType: "A",
			Blocked: cat != "", Category: cat, Reason: "group", RCode: "NOERROR", Latency: 4 * time.Millisecond}
	}
	writeLogs(t, ch, testch.UniqueNode("stats"), []querylog.Entry{
		e(h0, "10.0.0.1", "ahmet", "Muhasebe", "ads.example", "ads"),
		e(h0.Add(time.Minute), "10.0.0.1", "ahmet", "Muhasebe", "ads.example", "ads"),
		e(h0.Add(2*time.Minute), "10.0.0.1", "ahmet", "Muhasebe", "ok.example", ""),
		e(h0.Add(time.Hour), "10.0.0.2", "veli", "Muhasebe", "bet.example", "gambling"),
		e(h0.Add(time.Hour), "10.0.0.3", "veli", "Muhasebe", "ok.example", ""),
		e(h0.Add(2*time.Hour), "10.0.0.9", "", "", "ads.example", "ads"),
	})
	r := Range{From: day, To: day.AddDate(0, 0, 1), TZ: ist}

	tot, err := db.Totals(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if tot != (Totals{Queries: 6, Blocked: 4, AvgLatencyMS: 4, Users: 2, Clients: 4}) {
		t.Errorf("toplamlar %+v", tot)
	}

	bucket, pts, err := db.Series(ctx, r)
	if err != nil || bucket != "hour" || len(pts) != 24 {
		t.Fatalf("seri %s %d %v", bucket, len(pts), err)
	}
	if p := pts[10]; !p.Time.Equal(h0) || p.Queries != 3 || p.Blocked != 2 {
		t.Errorf("10:00 %+v", p)
	}
	if p := pts[11]; p.Queries != 2 || p.Blocked != 1 {
		t.Errorf("11:00 %+v", p)
	}
	week := Range{From: day.AddDate(0, 0, -3), To: day.AddDate(0, 0, 4), TZ: ist}
	bucket, pts, err = db.Series(ctx, week)
	if err != nil || bucket != "day" || len(pts) != 7 {
		t.Fatalf("haftalık seri %s %d %v", bucket, len(pts), err)
	}
	if p := pts[3]; !p.Time.Equal(day) || p.Queries != 6 || p.Blocked != 4 {
		t.Errorf("gün %+v", p)
	}

	cats, err := db.Categories(ctx, r)
	if err != nil || len(cats) != 2 || cats[0] != (CategoryCount{"ads", 3, 1, 2}) || cats[1] != (CategoryCount{"gambling", 1, 1, 1}) {
		t.Errorf("kategoriler %+v %v", cats, err)
	}
	top, err := db.TopBlocked(ctx, r, 10)
	if err != nil || len(top) != 2 || top[0] != (DomainCount{"ads.example", "ads", 3, 1, 2}) {
		t.Errorf("en çok engellenenler %+v %v", top, err)
	}
	groups, err := db.Groups(ctx, r)
	if err != nil || len(groups) != 2 || groups[0] != (GroupCount{"Muhasebe", 5, 3, 60, 2, "ads"}) ||
		groups[1] != (GroupCount{"", 1, 1, 100, 0, "ads"}) {
		t.Errorf("gruplar %+v %v", groups, err)
	}
	users, err := db.Users(ctx, r, 0)
	if err != nil || len(users) != 2 || users[0] != (UserCount{"ahmet", "Muhasebe", 3, 2, 66.67, 1, "ads", "", 0}) ||
		users[1] != (UserCount{"veli", "Muhasebe", 2, 1, 50, 2, "gambling", "", 0}) {
		t.Errorf("kullanıcılar %+v %v", users, err)
	}
	if _, err := db.Totals(ctx, Range{From: day, To: day}); err == nil {
		t.Error("boş aralık reddedilmeli")
	}
}
