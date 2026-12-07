package logdb

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/a1is3n/adfilter/internal/clickhouse"
)

// Dashboard ve raporlar saatlik özet tablolarından (dns_hourly,
// dns_clients_hourly, dns_blocked_hourly) okunur; ham loglara dokunmaz.
// Aralık saat başlarına yuvarlanır: [From'un saati, To).

// Range bir özet sorgusunun zaman aralığıdır.
type Range struct {
	From, To time.Time
	TZ       *time.Location // gün kovaları için; nil => UTC
}

func (r Range) params() (clickhouse.Params, error) {
	if !r.From.Before(r.To) {
		return nil, errors.New("başlangıç bitişten önce olmalı")
	}
	tz := "UTC"
	if r.TZ != nil {
		tz = r.TZ.String()
	}
	return clickhouse.Params{
		"from": r.From.UTC().Truncate(time.Hour).Format(time.DateTime),
		"to":   r.To.UTC().Format(time.DateTime),
		"tz":   tz,
	}, nil
}

const hourRange = "hour >= {from:DateTime('UTC')} AND hour < {to:DateTime('UTC')}"

// Totals bir aralığın genel sayaçlarıdır.
type Totals struct {
	Queries      uint64  `json:"total"`
	Blocked      uint64  `json:"blocked"`
	AvgLatencyMS float64 `json:"avg_latency_ms"`
	Users        uint64  `json:"users"`   // farklı kullanıcı adı (sayı; ad içermez)
	Clients      uint64  `json:"clients"` // farklı istemci IP'si
}

// Point zaman serisinin bir kovasıdır.
type Point struct {
	Time    time.Time `json:"t"`
	Queries uint64    `json:"total"`
	Blocked uint64    `json:"blocked"`
}

// Totals aralığın toplamlarını döner.
func (d *DB) Totals(ctx context.Context, r Range) (Totals, error) {
	p, err := r.params()
	if err != nil {
		return Totals{}, err
	}
	rows, err := clickhouse.QueryRows[Totals](ctx, d.c, `SELECT
		sum(queries) AS total, sumIf(queries, action = 'block') AS blocked,
		if(total = 0, 0, sum(latency_ms_sum) / total) AS avg_latency_ms
		FROM dns_hourly WHERE `+hourRange, p)
	if err != nil {
		return Totals{}, err
	}
	var t Totals
	if len(rows) > 0 {
		t = rows[0]
	}
	type uc struct {
		Users   uint64 `json:"users"`
		Clients uint64 `json:"clients"`
	}
	u, err := clickhouse.QueryRows[uc](ctx, d.c, `SELECT uniqExactIf(username, username != '') AS users,
		uniqExact(client_ip) AS clients FROM dns_clients_hourly WHERE `+hourRange, p)
	if err != nil {
		return Totals{}, err
	}
	if len(u) > 0 {
		t.Users, t.Clients = u[0].Users, u[0].Clients
	}
	return t, nil
}

// Series zaman serisini döner; aralık 3 günden uzunsa günlük, değilse saatlik
// kovalar. Boş kovalar sıfırla doldurulur.
func (d *DB) Series(ctx context.Context, r Range) (bucket string, pts []Point, err error) {
	p, err := r.params()
	if err != nil {
		return "", nil, err
	}
	loc := r.TZ
	if loc == nil {
		loc = time.UTC
	}
	bucket, expr := "hour", "hour"
	if r.To.Sub(r.From) > 72*time.Hour {
		bucket, expr = "day", "toDateTime(toStartOfDay(toTimeZone(hour, {tz:String})), {tz:String})"
	}
	rows, err := clickhouse.QueryRows[Point](ctx, d.c, `SELECT `+expr+` AS t,
		sum(queries) AS total, sumIf(queries, action = 'block') AS blocked
		FROM dns_hourly WHERE `+hourRange+` GROUP BY t ORDER BY t`, p)
	if err != nil {
		return "", nil, err
	}
	got := map[int64]Point{}
	for _, x := range rows {
		got[x.Time.Unix()] = x
	}
	step := func(t time.Time) time.Time { return t.Add(time.Hour) }
	start := r.From.UTC().Truncate(time.Hour)
	if bucket == "day" {
		f := r.From.In(loc)
		start = time.Date(f.Year(), f.Month(), f.Day(), 0, 0, 0, 0, loc)
		step = func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
	}
	for t := start; t.Before(r.To); t = step(t) {
		x, ok := got[t.Unix()]
		if !ok {
			x = Point{}
		}
		x.Time = t
		pts = append(pts, x)
	}
	return bucket, pts, nil
}

// CategoryCount bir kategorinin engellenen sorgu sayısıdır.
type CategoryCount struct {
	Category string `json:"category"`
	Blocked  uint64 `json:"blocked"`
	Users    uint64 `json:"users"`   // engellenen farklı kullanıcı sayısı
	Clients  uint64 `json:"clients"` // engellenen farklı istemci sayısı
}

// Categories engellenen sorguların kategori dağılımını döner (çoktan aza).
func (d *DB) Categories(ctx context.Context, r Range) ([]CategoryCount, error) {
	p, err := r.params()
	if err != nil {
		return nil, err
	}
	return clickhouse.QueryRows[CategoryCount](ctx, d.c, `SELECT category, sum(queries) AS blocked,
		uniqExactIf(username, username != '') AS users, uniqExact(client_ip) AS clients
		FROM dns_clients_hourly WHERE action = 'block' AND `+hourRange+`
		GROUP BY category ORDER BY blocked DESC, category`, p)
}

// DomainCount bir domainin engellenme sayısıdır.
type DomainCount struct {
	Domain   string `json:"domain"`
	Category string `json:"category"`
	Blocked  uint64 `json:"blocked"`
	Users    uint64 `json:"users"`
	Clients  uint64 `json:"clients"`
}

// TopBlocked en çok engellenen domainleri döner (kullanıcı adı içermez).
func (d *DB) TopBlocked(ctx context.Context, r Range, limit int) ([]DomainCount, error) {
	p, err := r.params()
	if err != nil {
		return nil, err
	}
	p["limit"] = strconv.Itoa(clampLimit(limit))
	return clickhouse.QueryRows[DomainCount](ctx, d.c, `SELECT qname AS domain, category,
		sum(queries) AS blocked, uniqExactIf(username, username != '') AS users, uniqExact(client_ip) AS clients
		FROM dns_blocked_hourly WHERE `+hourRange+`
		GROUP BY qname, category ORDER BY blocked DESC, domain LIMIT {limit:UInt32}`, p)
}

// GroupCount bir grubun (sorgu anında politikayı belirleyen grup) sayaçlarıdır.
type GroupCount struct {
	Group       string  `json:"group"`
	Queries     uint64  `json:"total"`
	Blocked     uint64  `json:"blocked"`
	BlockedPct  float64 `json:"blocked_pct"`
	Users       uint64  `json:"users"`
	TopCategory string  `json:"top_category"` // en çok engellenen kategori
}

// Groups grup raporunu döner (kullanıcı adı içermez). Grup adı boş satır,
// oturumu olmayan veya grubu kurala uymayan sorgulardır.
func (d *DB) Groups(ctx context.Context, r Range) ([]GroupCount, error) {
	p, err := r.params()
	if err != nil {
		return nil, err
	}
	return clickhouse.QueryRows[GroupCount](ctx, d.c, `SELECT grp AS `+"`group`"+`, sum(q) AS total,
		sum(b) AS blocked, round(if(total = 0, 0, 100 * blocked / total), 2) AS blocked_pct,
		uniqExactIf(username, username != '') AS users,
		argMaxIf(category, b, b > 0) AS top_category
		FROM (SELECT grp, username, category, sum(queries) AS q, sumIf(queries, action = 'block') AS b
		      FROM dns_clients_hourly WHERE `+hourRange+` GROUP BY grp, username, category)
		GROUP BY grp ORDER BY total DESC, grp`, p)
}

// UserCount bir kullanıcının sayaçlarıdır (kişisel veri; yalnızca logs yetkisi).
type UserCount struct {
	Username    string  `json:"username"`
	Group       string  `json:"group"` // en çok sorgu yapılan grup
	Queries     uint64  `json:"total"`
	Blocked     uint64  `json:"blocked"`
	BlockedPct  float64 `json:"blocked_pct"`
	Clients     uint64  `json:"clients"`      // farklı IP sayısı
	TopCategory string  `json:"top_category"` // en çok engellenen kategori
	// RADIUS kişisinde API doldurur; Username o zaman maskelidir.
	DisplayName string `json:"display_name,omitempty"`
	Person      int64  `json:"person,omitempty"`
}

// Users kullanıcı raporunu döner; limit 0 => hepsi. Oturumu olmayan
// sorgular (kullanıcı adı boş) dahil edilmez.
func (d *DB) Users(ctx context.Context, r Range, limit int) ([]UserCount, error) {
	p, err := r.params()
	if err != nil {
		return nil, err
	}
	lim := ""
	if limit > 0 {
		p["limit"] = strconv.Itoa(clampLimit(limit))
		lim = " LIMIT {limit:UInt32}"
	}
	return clickhouse.QueryRows[UserCount](ctx, d.c, `SELECT username, argMax(grp, q) AS `+"`group`"+`,
		sum(q) AS total, sum(b) AS blocked, round(if(total = 0, 0, 100 * blocked / total), 2) AS blocked_pct,
		length(groupUniqArrayArray(ips)) AS clients, argMaxIf(category, b, b > 0) AS top_category
		FROM (SELECT username, grp, category, sum(queries) AS q, sumIf(queries, action = 'block') AS b,
		             groupUniqArray(client_ip) AS ips
		      FROM dns_clients_hourly WHERE username != '' AND `+hourRange+` GROUP BY username, grp, category)
		GROUP BY username ORDER BY total DESC, username`+lim, p)
}

func clampLimit(n int) int {
	if n <= 0 || n > 1000 {
		return 1000
	}
	return n
}
