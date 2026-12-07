package backup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// fakeTool pg_dump yerine dosyaya sabit içerik yazan bir betiktir.
func fakeTool(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pg_dump")
	os.WriteFile(p, []byte("#!/bin/sh\nfor a; do case $a in --file=*) echo dump > \"${a#--file=}\";; --dbname=*) "+
		"case ${a#--dbname=} in *gizli*) echo parola komut satirinda >&2; exit 1;; esac;; esac; done\n"+
		"[ \"$PGPASSWORD\" = gizli ] || { echo PGPASSWORD yok >&2; exit 1; }\n"), 0o755)
	return p
}

func TestRunPruneVerify(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 10, 16, 2, 30, 0, 0, time.UTC)
	c := &Config{Dir: dir, DatabaseURL: "postgres://adfilter:gizli@postgres:5432/adfilter?sslmode=disable", PGDump: fakeTool(t),
		Keep: 14 * 24 * time.Hour,
		Now:  func() time.Time { return now }}
	var names []string
	for i := 0; i < 20; i++ {
		p, err := c.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, filepath.Base(p))
		now = now.AddDate(0, 0, 1)
	}
	os.MkdirAll(filepath.Join(dir, ".tmp-20261001-000000"), 0o750) // yarım kalmış (eski) yedek
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(filepath.Join(dir, ".tmp-20261001-000000"), old, old)
	c.prune()
	got, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	// prune anı 2026-11-05 02:30: 14 günden eski yedekler silinir.
	if !slices.Equal(got, names[len(names)-14:]) {
		t.Errorf("kalan yedekler %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".tmp-20261001-000000")); !os.IsNotExist(err) {
		t.Error("yarım kalmış yedek silinmeli")
	}
	last := filepath.Join(dir, got[len(got)-1])
	m, err := Verify(last)
	if err != nil || m.Files["postgres.dump"] == "" || m.ClickHouse {
		t.Fatalf("doğrulama: %+v %v", m, err)
	}
	os.WriteFile(filepath.Join(last, "postgres.dump"), []byte("bozuk"), 0o640)
	if _, err := Verify(last); err == nil {
		t.Error("bozuk dosya fark edilmeli")
	}
}

func TestCreatedName(t *testing.T) {
	for stmt, want := range map[string]string{
		"-- yorum\nCREATE TABLE adfilter.dns_log\n(\n ts DateTime\n)":            "dns_log",
		"CREATE MATERIALIZED VIEW adfilter.dns_hourly_mv TO adfilter.dns_hourly": "dns_hourly_mv",
		"SELECT 1": "",
	} {
		if got := createdName(stmt); got != want {
			t.Errorf("%q: %q", stmt, got)
		}
	}
}
