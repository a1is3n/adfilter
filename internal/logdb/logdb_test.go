package logdb

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/querylog"
	"github.com/a1is3n/adfilter/internal/testch"
)

func TestSplitStatements(t *testing.T) {
	got := splitStatements("-- yorum\nCREATE TABLE a\n(\n  x UInt8 -- satır içi kalır\n);\n\n-- başka\nSELECT 1;\nSELECT 2")
	want := []string{"CREATE TABLE a\n(\n  x UInt8 -- satır içi kalır\n)", "SELECT 1", "SELECT 2"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	b, _ := migrations.ReadFile("migrations/0001_init.sql")
	stmts := splitStatements(string(b))
	if len(stmts) != 7 {
		t.Errorf("0001: %d ifade", len(stmts))
	}
	for _, s := range stmts {
		if strings.Contains(s, ";") {
			t.Errorf("ifade içinde ';': %s", s)
		}
	}
}

func TestPrefixRange(t *testing.T) {
	for _, c := range []struct{ p, lo, hi string }{
		{"10.1.2.0/24", "::ffff:10.1.2.0", "::ffff:10.1.2.255"},
		{"10.1.2.3/32", "::ffff:10.1.2.3", "::ffff:10.1.2.3"},
		{"10.1.2.3/8", "::ffff:10.0.0.0", "::ffff:10.255.255.255"},
		{"2001:db8::/32", "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
	} {
		lo, hi := prefixRange(netip.MustParsePrefix(c.p))
		if lo.String() != c.lo || hi.String() != c.hi {
			t.Errorf("%s: %s - %s", c.p, lo, hi)
		}
	}
}

// TestMemory deploy/clickhouse yapılandırmasındaki sınırı ve system
// tablolarındaki SELECT yetkisini doğrular.
func TestMemory(t *testing.T) {
	ch := testch.Get(t)
	used, limit, err := New(ch.API(t)).Memory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if limit != 1717986918 || used <= 0 || used >= limit {
		t.Errorf("used=%d limit=%d", used, limit)
	}
}

// writeLogs kayıtları düğüm kullanıcısıyla ClickHouse'a yazar.
func writeLogs(t *testing.T, ch *testch.CH, node string, entries []querylog.Entry) {
	t.Helper()
	l, err := querylog.New(querylog.Config{Node: node, Sink: ch.Node(t), FlushInterval: time.Hour, Warnf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	for _, e := range entries {
		l.Log(e)
	}
	time.Sleep(50 * time.Millisecond) // kuyruk okunsun
	cancel()
	<-done // kapanışta kalanlar gönderilir
}

func TestSearch(t *testing.T) {
	ch := testch.Get(t)
	ctx := context.Background()
	db := New(ch.API(t))
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if applied, err := db.Migrate(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("ikinci migration: %v %v", applied, err)
	}
	node := testch.UniqueNode("logdb")
	base := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Millisecond)
	ip := netip.MustParseAddr
	writeLogs(t, ch, node, []querylog.Entry{
		{TS: base, ClientIP: ip("10.1.2.3"), Username: "ahmet", Group: "Muhasebe", QName: "ads.example.com", QType: "A",
			Blocked: true, Reason: "group", MatchKind: "category", Matched: "example.com", Category: "ads", RuleID: 4, PolicyID: 2, RCode: "NXDOMAIN"},
		{TS: base.Add(time.Second), ClientIP: ip("10.1.2.3"), Username: "ahmet", QName: "example.com", QType: "AAAA",
			Reason: "default", PolicyID: 1, RCode: "NOERROR", Categories: catSet(1), CategoryNames: []string{"ads", "news", "tracking"}},
		{TS: base.Add(2 * time.Second), ClientIP: ip("10.1.3.9"), Username: "veli", QName: "badexample.com", QType: "A",
			Reason: "default", PolicyID: 1, RCode: "NOERROR"},
		{TS: base.Add(3 * time.Second), ClientIP: ip("10.1.3.9"), QName: "track.cdn.net", QType: "A", Blocked: true,
			Reason: "network", MatchKind: "blacklist", Matched: "tracker.io", CNAME: "x.tracker.io", Category: "custom-blacklist",
			RuleID: 9, PolicyID: 3, RCode: "NXDOMAIN", SrcPort: 51234, Proto: "tcp",
			Categories: catSet(0, 2), CategoryNames: []string{"ads", "news", "tracking"}},
	})

	search := func(q Query) []string {
		t.Helper()
		q.Node = node
		if q.From.IsZero() {
			q.From, q.To = base.Add(-time.Minute), base.Add(time.Minute)
		}
		if q.Limit == 0 {
			q.Limit = 100
		}
		rows, _, err := db.Search(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.QName)
		}
		return out
	}
	cases := []struct {
		name string
		q    Query
		want []string
	}{
		{"hepsi, yeniden eskiye", Query{}, []string{"track.cdn.net", "badexample.com", "example.com", "ads.example.com"}},
		{"kullanıcı", Query{User: "ahmet"}, []string{"example.com", "ads.example.com"}},
		{"IP", Query{IP: netip.MustParsePrefix("10.1.3.9/32")}, []string{"track.cdn.net", "badexample.com"}},
		{"subnet", Query{IP: netip.MustParsePrefix("10.1.2.0/24")}, []string{"example.com", "ads.example.com"}},
		{"domain ve alt domainleri", Query{Domain: "example.com"}, []string{"example.com", "ads.example.com"}},
		{"eylem", Query{Action: "block"}, []string{"track.cdn.net", "ads.example.com"}},
		// Kategori: engelleyen kategori veya adın kategorilerinden biri.
		{"kategori", Query{Category: "ads"}, []string{"track.cdn.net", "ads.example.com"}},
		{"izinli satırın kategorisi", Query{Category: "news"}, []string{"example.com"}},
		{"kategori ve izinli", Query{Category: "news", Action: "allow"}, []string{"example.com"}},
		{"kategori ve engelli", Query{Category: "ads", Action: "block"}, []string{"track.cdn.net", "ads.example.com"}},
		{"kategori ve izinli, eşleşme yok", Query{Category: "ads", Action: "allow"}, nil},
		{"özel kategori", Query{Category: "custom-blacklist"}, []string{"track.cdn.net"}},
		{"grup", Query{Group: "Muhasebe"}, []string{"ads.example.com"}},
		{"politika", Query{Policy: 1}, []string{"badexample.com", "example.com"}},
		{"kural", Query{Rule: 9}, []string{"track.cdn.net"}},
		{"politika ve kural", Query{Policy: 2, Rule: 9}, nil},
		{"zaman aralığı", Query{From: base.Add(time.Second), To: base.Add(3 * time.Second)}, []string{"badexample.com", "example.com"}},
		{"eşleşme yok", Query{User: "yok"}, nil},
	}
	for _, c := range cases {
		if got := search(c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, beklenen %v", c.name, got, c.want)
		}
	}

	rows, truncated, err := db.Search(ctx, Query{Node: node, From: base.Add(-time.Minute), To: base.Add(time.Minute), Limit: 3})
	if err != nil || len(rows) != 3 || !truncated {
		t.Fatalf("limit: %d satır, truncated %v, %v", len(rows), truncated, err)
	}
	r := rows[0]
	if r.ClientIP != "10.1.3.9" || r.CNAME != "x.tracker.io" || r.MatchKind != "blacklist" || r.Matched != "tracker.io" ||
		r.Action != "block" || r.RuleID != 9 || r.PolicyID != 3 || r.Reason != "network" || r.RCode != "NXDOMAIN" ||
		!r.TS.Equal(base.Add(3*time.Second)) || r.Node != node || r.SrcPort != 51234 || r.Proto != "tcp" ||
		!slices.Equal(r.Categories, []string{"ads", "tracking"}) {
		t.Errorf("satır: %+v", r)
	}
	if r := rows[1]; r.SrcPort != 0 || r.Proto != "" || len(r.Categories) != 0 {
		t.Errorf("port/kategorisiz satır: %+v", r)
	}

	if _, _, err := db.Search(ctx, Query{From: base, To: base, Limit: 1}); err == nil {
		t.Error("boş aralık reddedilmeli")
	}
	if _, _, err := db.Search(ctx, Query{From: base, To: base.Add(time.Second), Limit: MaxLimit + 1}); err == nil {
		t.Error("büyük limit reddedilmeli")
	}
}

func TestRetention(t *testing.T) {
	ch := testch.Get(t)
	testch.Lock(t)
	ctx := context.Background()
	db := New(ch.API(t))
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	orig, err := db.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.SetRetention(context.Background(), orig["dns_log"], orig["dns_hourly"]) })

	if _, err := db.SetRetention(ctx, 30, 400); err != nil {
		t.Fatal(err)
	}
	got, _ := db.Retention(ctx)
	want := map[string]int{"dns_log": 30, "dns_hourly": 400, "dns_clients_hourly": 400, "dns_blocked_hourly": 400}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %d gün, beklenen %d", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("tablolar: %v", got)
	}
	// Değişmeyen tablolara dokunulmaz.
	changed, err := db.SetRetention(ctx, 30, 500)
	if err != nil || len(changed) != 3 {
		t.Errorf("değişen: %v %v", changed, err)
	}
	if _, err := db.SetRetention(ctx, 0, 10); err == nil {
		t.Error("0 gün reddedilmeli")
	}
}

func catSet(ids ...int) (cs domain.CategorySet) {
	for _, id := range ids {
		cs.Add(id)
	}
	return cs
}
