// Package backup, PostgreSQL'in (pg_dump, özel biçim) ve ClickHouse'un şema +
// özet tablolarının (ham sorgu logları hariç) yedeğini alır, eski yedekleri
// siler ve geri yükler.
//
// Her yedek hedef dizinde bir alt dizindir:
//
//	<dir>/20261016-023000/
//	    postgres.dump               pg_dump -Fc
//	    clickhouse-schema.sql       SHOW CREATE (tablolar, sonra view'lar)
//	    clickhouse/<tablo>.native.gz özet tabloları (Native, gzip)
//	    manifest.json               zaman, dosyalar, satır sayıları, SHA-256
//
// Yedek önce ".tmp-" önekli dizine yazılır, tamamlanınca yeniden adlandırılır;
// yarım kalan yedek geri yüklemede görünmez ve bir sonraki çalışmada silinir.
package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/clickhouse"
)

// SummaryTables yedeklenen ClickHouse tablolarıdır. dns_log (ham sorgu
// logları) yalnızca şema olarak yedeklenir.
var SummaryTables = []string{"dns_hourly", "dns_clients_hourly", "dns_blocked_hourly", "schema_migrations"}

const nameLayout = "20060102-150405"

// Config yedekleme ayarlarıdır.
type Config struct {
	Dir         string // hedef dizin
	DatabaseURL string // PostgreSQL (pg_dump/pg_restore)
	PGDump      string // pg_dump yolu; varsayılan "pg_dump"
	PGRestore   string // varsayılan "pg_restore"
	ClickHouse  *clickhouse.Client
	Keep        time.Duration // bundan eski yedekler silinir; varsayılan 14 gün
	Log         *slog.Logger
	Now         func() time.Time
}

// Manifest bir yedeğin özetidir.
type Manifest struct {
	Name       string            `json:"name"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
	Files      map[string]string `json:"files"` // dosya -> SHA-256
	Rows       map[string]uint64 `json:"clickhouse_rows,omitempty"`
	ClickHouse bool              `json:"clickhouse"`
}

func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Run bir yedek alır ve eski yedekleri siler; yedeğin dizinini döner.
func (c *Config) Run(ctx context.Context) (string, error) {
	start := c.now()
	name := start.Format(nameLayout)
	tmp := filepath.Join(c.Dir, ".tmp-"+name)
	final := filepath.Join(c.Dir, name)
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	m := Manifest{Name: name, StartedAt: start.UTC(), Files: map[string]string{}}

	pg := filepath.Join(tmp, "postgres.dump")
	cmd := pgCommand(ctx, or(c.PGDump, "pg_dump"), c.DatabaseURL, "--format=custom", "--compress=6", "--file="+pg)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("pg_dump: %v: %s", err, strings.TrimSpace(string(out)))
	}

	if c.ClickHouse != nil {
		rows, err := c.dumpClickHouse(ctx, tmp)
		if err != nil {
			return "", fmt.Errorf("clickhouse: %w", err)
		}
		m.Rows, m.ClickHouse = rows, true
	}

	if err := filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		sum, err := fileSHA(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(tmp, p)
		m.Files[filepath.ToSlash(rel)] = sum
		return nil
	}); err != nil {
		return "", err
	}
	m.FinishedAt = c.now().UTC()
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), b, 0o640); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, final); err != nil {
		return "", err
	}
	ok = true
	c.prune()
	return final, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type tableInfo struct {
	Name   string `json:"name"`
	Engine string `json:"engine"`
}

func (c *Config) dumpClickHouse(ctx context.Context, dir string) (map[string]uint64, error) {
	ch := c.ClickHouse
	tables, err := clickhouse.QueryRows[tableInfo](ctx, ch, "SELECT name, engine FROM system.tables WHERE database = {db:String} ORDER BY name",
		clickhouse.Params{"db": clickhouse.Database})
	if err != nil {
		return nil, err
	}
	// Önce tablolar, sonra materialized view'lar (hedef tabloları gerekir).
	sort.SliceStable(tables, func(i, j int) bool { return !isView(tables[i]) && isView(tables[j]) })
	var schema strings.Builder
	schema.WriteString("-- adfilter ClickHouse şeması (SHOW CREATE). Geri yükleme: adfilter-backup restore-clickhouse\n")
	for _, t := range tables {
		type stmt struct {
			Statement string `json:"statement"`
		}
		rows, err := clickhouse.QueryRows[stmt](ctx, ch, "SHOW CREATE TABLE "+clickhouse.Database+"."+t.Name, nil)
		if err != nil || len(rows) == 0 {
			return nil, fmt.Errorf("SHOW CREATE %s: %v", t.Name, err)
		}
		schema.WriteString(rows[0].Statement + ";\n\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "clickhouse-schema.sql"), []byte(schema.String()), 0o640); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "clickhouse"), 0o750); err != nil {
		return nil, err
	}
	rows := map[string]uint64{}
	for _, t := range SummaryTables {
		if !slices.ContainsFunc(tables, func(x tableInfo) bool { return x.Name == t }) {
			continue
		}
		type cnt struct {
			N uint64 `json:"n"`
		}
		n, err := clickhouse.QueryRows[cnt](ctx, ch, "SELECT count() AS n FROM "+clickhouse.Database+"."+t, nil)
		if err != nil {
			return nil, err
		}
		rows[t] = n[0].N
		if err := exportTable(ctx, ch, t, filepath.Join(dir, "clickhouse", t+".native.gz")); err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
	}
	return rows, nil
}

func isView(t tableInfo) bool { return strings.HasSuffix(t.Engine, "View") }

func exportTable(ctx context.Context, ch *clickhouse.Client, table, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 1<<20)
	zw, _ := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	if _, err := ch.Export(ctx, "SELECT * FROM "+clickhouse.Database+"."+table, "Native", zw); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

// List tamamlanmış yedekleri eskiden yeniye döner.
func List(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if _, err := time.Parse(nameLayout, e.Name()); err == nil && e.IsDir() {
			if _, err := os.Stat(filepath.Join(dir, e.Name(), "manifest.json")); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// prune Keep'ten eski yedekleri ve yarım kalmış geçici dizinleri siler. En
// yeni yedek her durumda korunur.
func (c *Config) prune() {
	keep := c.Keep
	if keep <= 0 {
		keep = 14 * 24 * time.Hour
	}
	names, err := List(c.Dir)
	if err != nil {
		return
	}
	cut := c.now().Add(-keep)
	for i, n := range names {
		t, _ := time.ParseInLocation(nameLayout, n, c.now().Location())
		if i < len(names)-1 && t.Before(cut) {
			if err := os.RemoveAll(filepath.Join(c.Dir, n)); err == nil && c.Log != nil {
				c.Log.Info("eski yedek silindi", "backup", n)
			}
		}
	}
	ents, _ := os.ReadDir(c.Dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
				os.RemoveAll(filepath.Join(c.Dir, e.Name()))
			}
		}
	}
}

// Verify yedeğin dosyalarını manifest'teki özetlerle karşılaştırır.
func Verify(path string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(path, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for f, want := range m.Files {
		got, err := fileSHA(filepath.Join(path, filepath.FromSlash(f)))
		if err != nil {
			return nil, err
		}
		if got != want {
			return nil, fmt.Errorf("%s: özet uyuşmuyor (dosya bozuk)", f)
		}
	}
	return &m, nil
}

// RestorePostgres yedeği veritabanına geri yükler (pg_restore --clean).
// adfilter-api durdurulmuş olmalıdır.
func (c *Config) RestorePostgres(ctx context.Context, path string) error {
	cmd := pgCommand(ctx, or(c.PGRestore, "pg_restore"), c.DatabaseURL, "--clean", "--if-exists", "--no-owner", "--single-transaction",
		"--exit-on-error", filepath.Join(path, "postgres.dump"))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_restore: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RestoreClickHouse şemayı (olmayan tabloları) kurar ve özet tablolarını
// geri yükler (bkz. restoreTable). Ham loglar (dns_log) boş başlar.
func (c *Config) RestoreClickHouse(ctx context.Context, path string) error {
	ch := c.ClickHouse
	if ch == nil {
		return errors.New("ClickHouse yapılandırılmamış")
	}
	schema, err := os.ReadFile(filepath.Join(path, "clickhouse-schema.sql"))
	if err != nil {
		return err
	}
	if err := ch.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+clickhouse.Database, nil); err != nil {
		return err
	}
	existing := map[string]bool{}
	ts, err := clickhouse.QueryRows[tableInfo](ctx, ch, "SELECT name, engine FROM system.tables WHERE database = {db:String}",
		clickhouse.Params{"db": clickhouse.Database})
	if err != nil {
		return err
	}
	for _, t := range ts {
		existing[t.Name] = true
	}
	for _, stmt := range strings.Split(string(schema), ";\n\n") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || strings.HasPrefix(stmt, "--") && !strings.Contains(stmt, "\n") {
			continue
		}
		name := createdName(stmt)
		if name == "" || existing[name] {
			continue
		}
		if err := ch.Exec(ctx, stmt, nil); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	for _, t := range SummaryTables {
		if err := c.restoreTable(ctx, path, t); err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
	}
	return nil
}

// restoreTable bir özet tablosunu geri yükler. Tablo boşsa yedek doğrudan
// yazılır. Doluysa (ör. düğümler geri yüklemeden önce log yazmaya başladı)
// yedek geçici tabloya alınır ve yalnızca tablodaki en eski saatten önceki
// satırlar eklenir; aynı saat iki kez sayılmaz.
func (c *Config) restoreTable(ctx context.Context, path, t string) error {
	ch := c.ClickHouse
	f, err := os.Open(filepath.Join(path, "clickhouse", t+".native.gz"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	type cnt struct {
		N uint64 `json:"n"`
	}
	full := clickhouse.Database + "." + t
	n, err := clickhouse.QueryRows[cnt](ctx, ch, "SELECT count() AS n FROM "+full, nil)
	if err != nil {
		return err
	}
	if n[0].N == 0 {
		return ch.Import(ctx, full, "Native", bufio.NewReaderSize(f, 1<<20), true)
	}
	if t == "schema_migrations" {
		return nil // API şemayı zaten kurmuş
	}
	tmp := clickhouse.Database + ".restore_" + t
	if err := ch.Exec(ctx, "DROP TABLE IF EXISTS "+tmp, nil); err != nil {
		return err
	}
	if err := ch.Exec(ctx, "CREATE TABLE "+tmp+" AS "+full, nil); err != nil {
		return err
	}
	defer ch.Exec(context.WithoutCancel(ctx), "DROP TABLE IF EXISTS "+tmp, nil)
	if err := ch.Import(ctx, tmp, "Native", bufio.NewReaderSize(f, 1<<20), true); err != nil {
		return err
	}
	if c.Log != nil {
		c.Log.Warn("tablo boş değil; yalnızca mevcut verilerden eski saatler geri yükleniyor", "table", t, "rows", n[0].N)
	}
	return ch.Exec(ctx, "INSERT INTO "+full+" SELECT * FROM "+tmp+" WHERE hour < (SELECT min(hour) FROM "+full+")", nil)
}

// createdName "CREATE TABLE adfilter.x ..." ifadesindeki tablo adını döner.
func createdName(stmt string) string {
	for _, l := range strings.Split(stmt, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "--") || l == "" {
			continue
		}
		f := strings.Fields(l)
		for i, w := range f {
			if strings.Contains(w, ".") && i > 0 && (f[i-1] == "TABLE" || f[i-1] == "VIEW") {
				_, n, _ := strings.Cut(w, ".")
				return strings.Trim(n, "`")
			}
		}
		return ""
	}
	return ""
}

// pgCommand pg_dump/pg_restore komutunu kurar. Bağlantı dizesindeki parola
// komut satırında (/proc/<pid>/cmdline, ps) görünmesin diye PGPASSWORD ortam
// değişkeniyle verilir; --dbname parolasız URL alır. URL ayrıştırılamazsa
// (anahtar=değer biçimi) olduğu gibi geçilir.
func pgCommand(ctx context.Context, name, dbURL string, args ...string) *exec.Cmd {
	env := os.Environ()
	if u, err := url.Parse(dbURL); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			env = append(env, "PGPASSWORD="+pw)
			u.User = url.User(u.User.Username())
			dbURL = u.String()
		}
	}
	cmd := exec.CommandContext(ctx, name, append(args, "--dbname="+dbURL)...)
	cmd.Env = env
	return cmd
}
