// Package logdb, API'nin ClickHouse tarafıdır: şemayı (migration'lar) kurar,
// ayarlardaki saklama sürelerini tablolara TTL olarak uygular ve ham sorgu
// loglarında arama yapar.
package logdb

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/clickhouse"
)

//go:embed migrations/*.sql
var migrations embed.FS

// DB adfilter veritabanıdır.
type DB struct {
	root *clickhouse.Client // varsayılan veritabanı yok (CREATE DATABASE için)
	c    *clickhouse.Client
}

// New, c ile (adfilter_api kullanıcısı) DB döner.
func New(c *clickhouse.Client) *DB {
	return &DB{root: c, c: c.WithDatabase(clickhouse.Database)}
}

// Ping sunucuya erişimi denetler.
func (d *DB) Ping(ctx context.Context) error { return d.root.Ping(ctx) }

// Memory sunucunun kullandığı belleği ve max_server_memory_usage sınırını
// (0: tanımsız) döner. Kullanım, bellek izleyicisi ile cgroup kullanımının
// büyüğüdür; sunucu sınırı bu değerlere uygular. system tablolarında SELECT
// yetkisi gerekir (deploy/clickhouse/users.d).
func (d *DB) Memory(ctx context.Context) (used, limit int64, err error) {
	type row struct {
		Used  int64 `json:"used"`
		Limit int64 `json:"limit"`
	}
	rows, err := clickhouse.QueryRows[row](ctx, d.root, `SELECT
		greatest(
			(SELECT toInt64(ifNull(max(value), 0)) FROM system.metrics WHERE metric = 'MemoryTracking'),
			(SELECT toInt64(ifNull(max(value), 0)) FROM system.asynchronous_metrics WHERE metric = 'CGroupMemoryUsed')) AS used,
		(SELECT toInt64OrZero(any(value)) FROM system.server_settings WHERE name = 'max_server_memory_usage') AS limit`, nil)
	if err != nil {
		return 0, 0, err
	}
	if len(rows) != 1 {
		return 0, 0, errors.New("bellek sorgusu sonuç döndürmedi")
	}
	return rows[0].Used, rows[0].Limit, nil
}

// Migrate veritabanını ve eksik migration'ları uygular; uygulananların adlarını
// döner. Her ifade idempotenttir (IF NOT EXISTS); yarıda kalan bir migration
// yeniden çalıştırılabilir.
func (d *DB) Migrate(ctx context.Context) ([]string, error) {
	if err := d.root.Exec(ctx, "CREATE DATABASE IF NOT EXISTS "+clickhouse.Database, nil); err != nil {
		return nil, err
	}
	if err := d.c.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations
		(version UInt32, name String, applied_at DateTime('UTC') DEFAULT now())
		ENGINE = MergeTree ORDER BY version`, nil); err != nil {
		return nil, err
	}
	type applied struct {
		Version uint32 `json:"version"`
	}
	rows, err := clickhouse.QueryRows[applied](ctx, d.c, "SELECT version FROM schema_migrations", nil)
	if err != nil {
		return nil, err
	}
	done := map[uint32]bool{}
	for _, r := range rows {
		done[r.Version] = true
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var out []string
	for _, path := range names {
		name := strings.TrimPrefix(path, "migrations/")
		ver, err := strconv.ParseUint(strings.SplitN(name, "_", 2)[0], 10, 32)
		if err != nil {
			return out, fmt.Errorf("migration adı %s: sürüm numarası yok", name)
		}
		if done[uint32(ver)] {
			continue
		}
		b, err := migrations.ReadFile(path)
		if err != nil {
			return out, err
		}
		for i, stmt := range splitStatements(string(b)) {
			if err := d.c.Exec(ctx, stmt, nil); err != nil {
				return out, fmt.Errorf("%s, ifade %d: %w", name, i+1, err)
			}
		}
		if err := d.c.Exec(ctx, "INSERT INTO schema_migrations (version, name) VALUES ({v:UInt32}, {n:String})",
			clickhouse.Params{"v": strconv.FormatUint(ver, 10), "n": name}); err != nil {
			return out, err
		}
		out = append(out, name)
	}
	return out, nil
}

// splitStatements SQL dosyasını ifadelere böler: "--" ile başlayan satırlar
// atılır, ifadeler satır sonundaki ";" ile biter.
func splitStatements(sql string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(sql, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "--") {
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
		if strings.HasSuffix(t, ";") {
			out = append(out, strings.TrimSuffix(strings.TrimSpace(cur.String()), ";"))
			cur.Reset()
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// Saklama süresi uygulanan tablolar ve TTL ifadelerindeki zaman sütunu.
var (
	rawTables     = map[string]string{"dns_log": "toDateTime(ts)"}
	summaryTables = map[string]string{"dns_hourly": "hour", "dns_clients_hourly": "hour", "dns_blocked_hourly": "hour"}
)

var ttlDays = regexp.MustCompile(`\bTTL\s.*?toIntervalDay\((\d+)\)`)

// Retention tabloların güncel saklama süreleridir (gün).
func (d *DB) Retention(ctx context.Context) (map[string]int, error) {
	type tbl struct {
		Name   string `json:"name"`
		Engine string `json:"engine_full"`
	}
	rows, err := clickhouse.QueryRows[tbl](ctx, d.c,
		"SELECT name, engine_full FROM system.tables WHERE database = {db:String}",
		clickhouse.Params{"db": clickhouse.Database})
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, r := range rows {
		if _, ok := rawTables[r.Name]; !ok {
			if _, ok := summaryTables[r.Name]; !ok {
				continue
			}
		}
		if m := ttlDays.FindStringSubmatch(r.Engine); m != nil {
			out[r.Name], _ = strconv.Atoi(m[1])
		} else {
			out[r.Name] = 0 // TTL yok
		}
	}
	return out, nil
}

// SetRetention ham loglara rawDays, özet tablolarına summaryDays saklama
// süresini uygular. Yalnızca farklı olan tablolar değiştirilir; değişenlerin
// adları döner. Süre kısaltılırsa eski bölümler arka planda silinir.
func (d *DB) SetRetention(ctx context.Context, rawDays, summaryDays int) ([]string, error) {
	if rawDays <= 0 || summaryDays <= 0 {
		return nil, errors.New("saklama süresi pozitif olmalı")
	}
	cur, err := d.Retention(ctx)
	if err != nil {
		return nil, err
	}
	var changed []string
	apply := func(tables map[string]string, days int) error {
		for _, name := range slices.Sorted(maps.Keys(tables)) {
			have, ok := cur[name]
			if !ok {
				return fmt.Errorf("tablo %s yok (şema kurulmamış)", name)
			}
			if have == days {
				continue
			}
			q := fmt.Sprintf("ALTER TABLE %s MODIFY TTL %s + toIntervalDay(%d)", name, tables[name], days)
			if err := d.c.Exec(ctx, q, nil); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			changed = append(changed, fmt.Sprintf("%s: %d -> %d gün", name, have, days))
		}
		return nil
	}
	if err := apply(rawTables, rawDays); err != nil {
		return changed, err
	}
	return changed, apply(summaryTables, summaryDays)
}

// Query ham log araması filtresidir. Boş alanlar filtrelenmez.
type Query struct {
	From, To time.Time    // [From, To)
	User     string       // kullanıcı adı (tam eşleşme, küçük harf)
	Users    []string     // kullanıcı adlarından biri (RADIUS kişi araması); User ile birlikte verilmez
	IP       netip.Prefix // IP veya subnet
	Domain   string       // domain ve alt domainleri
	Action   string       // allow | block
	Category string
	Group    string
	Node     string
	Policy   uint32 // policy_id (0: filtre yok)
	Rule     uint32 // rule_id (0: filtre yok)
	Limit    int    // 1..MaxLimit
}

// MaxLimit bir aramada dönebilecek en fazla satırdır.
const MaxLimit = 1000

// Row bir ham log satırıdır.
type Row struct {
	TS        time.Time `json:"ts"`
	Node      string    `json:"node"`
	ClientIP  string    `json:"client_ip"`
	SrcPort   uint16    `json:"src_port"` // istemcinin kaynak portu; 0 => eski düğüm
	Proto     string    `json:"proto"`    // udp, tcp; boş => eski düğüm
	Username  string    `json:"username"`
	Group     string    `json:"grp"`
	QName     string    `json:"qname"`
	QType     string    `json:"qtype"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
	MatchKind string    `json:"match_kind"`
	Matched   string    `json:"matched"`
	CNAME     string    `json:"cname"`
	Upstream  string    `json:"upstream"`
	Category  string    `json:"category"`
	// Categories adın bulunduğu tüm kategorilerdir (izinli sorgularda da).
	Categories []string `json:"categories"`
	RuleID     uint32   `json:"rule_id"`
	Selector   string   `json:"selector"`   // kuralın eşleşen seçicisi ("group:IT"); boş => yok
	ListEntry  uint32   `json:"list_entry"` // kararı veren merkezi liste girdisi; 0 => yok
	PolicyID   uint32   `json:"policy_id"`
	RCode      string   `json:"rcode"`
	LatencyMS  uint16   `json:"latency_ms"`
	// RADIUS kişisinde API doldurur (ClickHouse'ta yok); Username o zaman
	// maskelidir.
	DisplayName string `json:"display_name,omitempty"`
	Person      int64  `json:"person,omitempty"`
}

const chTime = "2006-01-02 15:04:05.000"

// Search filtreye uyan logları yeniden eskiye döner. Sonuç Limit'ten fazlaysa
// truncated true olur (sonraki sayfa için To = son satırın zamanı).
func (d *DB) Search(ctx context.Context, q Query) (rows []Row, truncated bool, err error) {
	if q.Limit <= 0 || q.Limit > MaxLimit {
		return nil, false, fmt.Errorf("limit 1..%d olmalı", MaxLimit)
	}
	if !q.From.Before(q.To) {
		return nil, false, errors.New("başlangıç bitişten önce olmalı")
	}
	where := []string{"ts >= {from:DateTime64(3, 'UTC')}", "ts < {to:DateTime64(3, 'UTC')}"}
	p := clickhouse.Params{"from": q.From.UTC().Format(chTime), "to": q.To.UTC().Format(chTime),
		"limit": strconv.Itoa(q.Limit + 1)}
	add := func(cond, key, val string) {
		if val != "" {
			where = append(where, cond)
			p[key] = val
		}
	}
	add("username = {user:String}", "user", q.User)
	if len(q.Users) > 0 {
		add("username IN {users:Array(String)}", "users", arrayParam(q.Users))
	}
	add("action = {action:String}", "action", q.Action)
	// Engelleyen kategori veya adın kategorilerinden biri (izinli satırlar da).
	add("(category = {category:String} OR has(categories, {category:String}))", "category", q.Category)
	add("grp = {grp:String}", "grp", q.Group)
	add("node = {node:String}", "node", q.Node)
	if q.Policy != 0 {
		add("policy_id = {policy:UInt32}", "policy", strconv.FormatUint(uint64(q.Policy), 10))
	}
	if q.Rule != 0 {
		add("rule_id = {rule:UInt32}", "rule", strconv.FormatUint(uint64(q.Rule), 10))
	}
	if q.Domain != "" {
		where = append(where, "(qname = {domain:String} OR endsWith(qname, {domain_suffix:String}))")
		p["domain"], p["domain_suffix"] = q.Domain, "."+q.Domain
	}
	if q.IP.IsValid() {
		lo, hi := prefixRange(q.IP)
		where = append(where, "client_ip BETWEEN {ip_lo:IPv6} AND {ip_hi:IPv6}")
		p["ip_lo"], p["ip_hi"] = lo.String(), hi.String()
	}
	sql := `SELECT ts, node, client_ip, src_port, proto, username, grp, qname, qtype, action, reason, match_kind, matched,
		cname, upstream, category, categories, rule_id, selector, list_entry, policy_id, rcode, latency_ms
		FROM dns_log WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY ts DESC LIMIT {limit:UInt32}`
	rows, err = clickhouse.QueryRows[Row](ctx, d.c, sql, p)
	if err != nil {
		return nil, false, err
	}
	for i := range rows {
		if a, err := netip.ParseAddr(rows[i].ClientIP); err == nil {
			rows[i].ClientIP = a.Unmap().String()
		}
	}
	if len(rows) > q.Limit {
		rows, truncated = rows[:q.Limit], true
	}
	return rows, truncated, nil
}

// arrayParam dizgeleri ClickHouse Array(String) parametresi olarak yazar
// (['a','b']; \ ve ' kaçışlı).
func arrayParam(ss []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, s := range ss {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('\'')
		b.WriteString(chEscaper.Replace(s))
		b.WriteByte('\'')
	}
	b.WriteByte(']')
	return b.String()
}

var chEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// prefixRange prefix'in ilk ve son adresini IPv6 sütunundaki biçimiyle
// (IPv4 için ::ffff:a.b.c.d) döner.
func prefixRange(p netip.Prefix) (lo, hi netip.Addr) {
	p = p.Masked()
	bits := p.Bits()
	a := p.Addr()
	if a.Is4() {
		a = netip.AddrFrom16(a.As16())
		bits += 96
	}
	b := a.As16()
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return a, netip.AddrFrom16(b)
}
