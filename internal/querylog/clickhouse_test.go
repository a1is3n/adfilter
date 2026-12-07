package querylog

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/a1is3n/adfilter/internal/clickhouse"
	"github.com/a1is3n/adfilter/internal/logdb"
	"github.com/a1is3n/adfilter/internal/testch"
)

// Düğüm kullanıcısıyla gerçek ClickHouse'a yazma: tekilleştirme, saatlik
// özetler, yetki sınırları ve hata sınıflandırması.
func TestClickHouseNodeWrites(t *testing.T) {
	ch := testch.Get(t)
	ctx := context.Background()
	api := ch.API(t)
	if _, err := logdb.New(api).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	node := ch.Node(t)
	name := testch.UniqueNode("ql")
	now := time.Now().UTC().Truncate(time.Hour).Add(10 * time.Minute)
	entries := []Entry{
		{TS: now, ClientIP: mustAddr("10.1.2.3"), Username: "ahmet", Group: "Muhasebe", QName: "ads.example.com", QType: "A",
			Blocked: true, Reason: "group", MatchKind: "category", Matched: "example.com", Category: "ads", RuleID: 4, PolicyID: 2,
			RCode: "NXDOMAIN", Latency: 2 * time.Millisecond},
		{TS: now.Add(time.Second), ClientIP: mustAddr("10.1.2.3"), Username: "ahmet", QName: "www.example.internal", QType: "A",
			Reason: "default", PolicyID: 1, RCode: "NOERROR", Latency: 30 * time.Millisecond},
	}
	gz, err := encode(name, entries)
	if err != nil {
		t.Fatal(err)
	}
	tok := "test" + name
	// Cevap kaybolup yeniden gönderilen gövde iki kez yazılmaz (özetler dahil).
	for range 2 {
		if err := node.Insert(ctx, Table, tok, gz); err != nil {
			t.Fatal(err)
		}
	}
	type count struct {
		N uint64 `json:"n"`
	}
	q := func(sql string) uint64 {
		t.Helper()
		rows, err := clickhouse.QueryRows[count](ctx, api, sql, clickhouse.Params{"node": name, "user": "ahmet"})
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %v", sql, err)
		}
		return rows[0].N
	}
	if n := q("SELECT count() AS n FROM adfilter.dns_log WHERE node = {node:String}"); n != 2 {
		t.Errorf("dns_log: %d satır", n)
	}
	if n := q("SELECT sum(queries) AS n FROM adfilter.dns_hourly WHERE node = {node:String}"); n != 2 {
		t.Errorf("dns_hourly: %d", n)
	}
	if n := q("SELECT sum(latency_ms_sum) AS n FROM adfilter.dns_hourly WHERE node = {node:String}"); n != 32 {
		t.Errorf("gecikme toplamı: %d", n)
	}
	type blocked struct {
		QName    string `json:"qname"`
		Username string `json:"username"`
		ClientIP string `json:"client_ip"`
		Queries  uint64 `json:"queries"`
	}
	bl, err := clickhouse.QueryRows[blocked](ctx, api, `SELECT qname, username, toString(client_ip) AS client_ip,
		sum(queries) AS queries FROM adfilter.dns_blocked_hourly WHERE hour = {h:DateTime('UTC')} AND qname = 'ads.example.com'
		AND username = 'ahmet' GROUP BY qname, username, client_ip`, clickhouse.Params{"h": now.Truncate(time.Hour).Format("2006-01-02 15:04:05")})
	if err != nil || len(bl) != 1 || bl[0].Queries < 1 || bl[0].ClientIP != "::ffff:10.1.2.3" {
		t.Errorf("dns_blocked_hourly: %+v %v", bl, err)
	}
	if n := q("SELECT sum(queries) AS n FROM adfilter.dns_clients_hourly WHERE hour >= now() - INTERVAL 2 HOUR AND username = {user:String} AND grp = 'Muhasebe'"); n < 1 {
		t.Errorf("dns_clients_hourly: %d", n)
	}

	// Düğüm kullanıcısı yalnızca dns_log'a yazabilir.
	if err := node.Query(ctx, "SELECT count() FROM adfilter.dns_log", nil, func([]byte) error { return nil }); err == nil {
		t.Error("düğüm kullanıcısı okuyamamalı")
	}
	if err := node.Insert(ctx, "adfilter.dns_hourly", "", gz); err == nil {
		t.Error("düğüm kullanıcısı özet tablosuna yazamamalı")
	}

	// Bozuk veri reddedilir (yeniden denenmez); bağlantı/kimlik hataları denenir.
	err = node.Insert(ctx, Table, "", gzipBytes(t, []byte("{\"ts\":\"dün\",\"client_ip\":\"x\"}\n")))
	if !clickhouse.Rejected(err) {
		t.Errorf("bozuk satır Rejected olmalı: %v", err)
	}
	wrong, _ := clickhouse.New(clickhouse.Config{URL: ch.URL, User: "adfilter_node", Password: "yanlis", CAFile: ch.CAFile})
	err = wrong.Insert(ctx, Table, "", gz)
	var ce *clickhouse.Error
	if !errors.As(err, &ce) || clickhouse.Rejected(err) {
		t.Errorf("yanlış parola yeniden denenebilir olmalı: %v", err)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func gzipBytes(t *testing.T, b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

// Loglayıcı uçtan uca: kuyruk -> ClickHouse; kapanışta kalanlar gönderilir.
func TestClickHouseLogger(t *testing.T) {
	ch := testch.Get(t)
	ctx := context.Background()
	if _, err := logdb.New(ch.API(t)).Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := testch.UniqueNode("ql")
	l, err := New(Config{Node: name, Sink: ch.Node(t), BatchSize: 500, FlushInterval: 50 * time.Millisecond,
		SpoolDir: t.TempDir(), Warnf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	stop := run(t, l)
	for i := range 1234 {
		e := entry(i)
		e.TS = time.Now()
		l.Log(e)
	}
	waitFor(t, "1234 satır", func() bool { return testutil.ToFloat64(l.m.Sent) == 1234 })
	stop()
	type count struct {
		N uint64 `json:"n"`
	}
	rows, err := clickhouse.QueryRows[count](ctx, ch.API(t), "SELECT count() AS n FROM adfilter.dns_log WHERE node = {node:String}",
		clickhouse.Params{"node": name})
	if err != nil || rows[0].N != 1234 {
		t.Errorf("%+v %v", rows, err)
	}
}
