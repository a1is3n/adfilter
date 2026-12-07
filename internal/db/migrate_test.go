package db_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/a1is3n/adfilter/internal/db"
	"github.com/a1is3n/adfilter/internal/testdb"
)

// 00007: politikaların whitelist/blacklist'i kapsamı o politika olan merkezi
// liste girdilerine taşınır; geri alınca tek politikalı girdiler geri döner.
func TestListEntriesMigration(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.NewURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { sqlDB.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 6); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`UPDATE policies SET whitelist = '{b.example,a.example}', blacklist = '{c.example}' WHERE id = 1`)
	exec(`INSERT INTO policies (id, name, blacklist) VALUES (2, 'Kisitli', '{d.example}')`)
	var v0 int64
	sqlDB.QueryRowContext(ctx, `SELECT version FROM state`).Scan(&v0)

	if _, err := p.UpTo(ctx, 7); err != nil {
		t.Fatal(err)
	}
	type row struct {
		kind, domain, scope, by string
		policy                  int
	}
	var got []row
	rows, err := sqlDB.QueryContext(ctx, `SELECT e.kind, e.domain, e.scope, e.created_by, lp.policy_id
		FROM list_entries e JOIN list_entry_policies lp ON lp.entry_id = e.id ORDER BY e.id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.kind, &r.domain, &r.scope, &r.by, &r.policy); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	rows.Close()
	want := []row{{"allow", "b.example", "policies", "migration", 1}, {"allow", "a.example", "policies", "migration", 1},
		{"block", "c.example", "policies", "migration", 1}, {"block", "d.example", "policies", "migration", 2}}
	if !slices.Equal(got, want) {
		t.Fatalf("taşınan girdiler:\n got %v\nwant %v", got, want)
	}
	var v1 int64
	sqlDB.QueryRowContext(ctx, `SELECT version FROM state`).Scan(&v1)
	if v1 != v0+2 {
		t.Errorf("her politika için durum sürümü artmalı: %d -> %d", v0, v1)
	}
	if _, err := sqlDB.ExecContext(ctx, `SELECT whitelist FROM policies`); err == nil {
		t.Error("whitelist sütunu kaldırılmalı")
	}

	if _, err := p.DownTo(ctx, 6); err != nil {
		t.Fatal(err)
	}
	var wl, bl []string
	m := pgtype.NewMap()
	if err := sqlDB.QueryRowContext(ctx, `SELECT whitelist, blacklist FROM policies WHERE id = 1`).Scan(
		m.SQLScanner(&wl), m.SQLScanner(&bl)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(wl, []string{"b.example", "a.example"}) || !slices.Equal(bl, []string{"c.example"}) {
		t.Fatalf("geri alma: %v %v", wl, bl)
	}
}

// 00008: mevcut tek seçicili kurallar aynen (aynı ID'yle) seçici listesine
// taşınır; tek seçici alanları kalır.
func TestRuleSelectorsMigration(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.NewURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { sqlDB.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 7); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO rules (id, selector_type, selector, sid, policy_id, priority) VALUES (7, 'group', 'IT', 'S-1-5-21-1-2-3-1105', 1, 10)`,
		`INSERT INTO rules (id, selector_type, selector, policy_id, priority, locked) VALUES (12, 'subnet', '10.99.0.0/16', 1, 20, true)`,
	} {
		if _, err := sqlDB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := p.UpTo(ctx, 8); err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	rows, err := sqlDB.QueryContext(ctx, `SELECT id, selector_type || ' ' || selector || ' ' || selectors::text FROM rules`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int
		var s string
		if err := rows.Scan(&id, &s); err != nil {
			t.Fatal(err)
		}
		got[id] = s
	}
	rows.Close()
	want := map[int]string{
		7:  `group IT [{"sid": "S-1-5-21-1-2-3-1105", "type": "group", "value": "IT"}]`,
		12: `subnet 10.99.0.0/16 [{"sid": "", "type": "subnet", "value": "10.99.0.0/16"}]`,
	}
	if len(got) != 2 || got[7] != want[7] || got[12] != want[12] {
		t.Fatalf("taşınan kurallar:\n got %v\nwant %v", got, want)
	}
	// Kilitli kuralda artık kullanıcı/grup seçicisi de olabilir.
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO rules (selector_type, selector, policy_id, priority, locked) VALUES ('group', 'Misafir', 1, 30, true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `DELETE FROM rules WHERE selector = 'Misafir'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `SELECT selectors FROM rules`); err == nil {
		t.Error("geri alınca selectors sütunu kalkmalı")
	}
}

// 00009: mevcut tek zamanlama aralık listesine taşınır.
func TestRuleSchedulesMigration(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.NewURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { sqlDB.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 8); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO rules (id, selector_type, selector, policy_id, priority, schedule) VALUES (44, 'group', 'Domain Users', 1, 10, '{"days": [1], "start": 720, "end": 840}')`,
		`INSERT INTO rules (id, selector_type, selector, policy_id, priority) VALUES (45, 'group', 'IT', 1, 20)`,
		`INSERT INTO rules (id, selector_type, selector, policy_id, priority, schedule) VALUES (46, 'group', 'X', 1, 30, 'null')`,
	} {
		if _, err := sqlDB.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := p.UpTo(ctx, 9); err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	rows, err := sqlDB.QueryContext(ctx, `SELECT id, schedules::text FROM rules`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int
		var s string
		if err := rows.Scan(&id, &s); err != nil {
			t.Fatal(err)
		}
		got[id] = s
	}
	rows.Close()
	if got[44] != `[{"end": 840, "days": [1], "start": 720}]` || got[45] != `[]` || got[46] != `[]` {
		t.Fatalf("taşınan aralıklar: %v", got)
	}
	if _, err := p.DownTo(ctx, 8); err != nil {
		t.Fatal(err)
	}
}

// 00010: radius_people tablosu; geri alınca kalkar.
func TestRadiusPeopleMigration(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.NewURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { sqlDB.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO radius_people (username, last_seen) VALUES ('12345678901', now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO radius_people (username, last_seen) VALUES ('12345678901', now())`); err == nil {
		t.Error("username benzersiz olmalı")
	}
	if _, err := p.DownTo(ctx, 9); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `SELECT 1 FROM radius_people`); err == nil {
		t.Error("geri alınca radius_people kalkmalı")
	}
}

// 00011 ve 00012: kişi araması sütunu ve indeksleri; 11 → 12 → 11 → 10 geri
// dönüşlü (bir site 00011 ile açıldı, 00012 üstüne gelir).
func TestRadiusPeopleSearchMigrations(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, testdb.NewURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { sqlDB.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 11); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO radius_people (username, display_name, last_seen) VALUES ('AB12CD', 'MEHMET DEMİR', now())`); err != nil {
		t.Fatal(err)
	}
	indexDef := func() string {
		var d string
		if err := sqlDB.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE indexname = 'radius_people_last4'`).Scan(&d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := indexDef(); strings.Contains(d, "adfilter_fold") {
		t.Errorf("00011 indeksi katlanmamış olmalı: %s", d)
	}
	if _, err := p.UpTo(ctx, 12); err != nil {
		t.Fatal(err)
	}
	var fold string
	if err := sqlDB.QueryRowContext(ctx, `SELECT name_fold FROM radius_people WHERE adfilter_fold(right(username, 4)) = '12cd'`).Scan(&fold); err != nil || fold != "mehmet demir" {
		t.Errorf("00012 sonrası son 4 katlanmış aranmalı: %q %v", fold, err)
	}
	if d := indexDef(); !strings.Contains(d, "adfilter_fold") {
		t.Errorf("00012 indeksi katlanmış olmalı: %s", d)
	}
	if _, err := p.DownTo(ctx, 11); err != nil {
		t.Fatal(err)
	}
	if d := indexDef(); strings.Contains(d, "adfilter_fold") {
		t.Errorf("00012 geri alınca eski indeks dönmeli: %s", d)
	}
	if _, err := p.DownTo(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `SELECT name_fold FROM radius_people`); err == nil {
		t.Error("00011 geri alınca name_fold kalkmalı")
	}
}
