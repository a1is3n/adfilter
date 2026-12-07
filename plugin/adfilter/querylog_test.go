package adfilter

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/querylog"
)

// memSink gönderilen satırları bellekte toplar.
type memSink struct {
	mu   sync.Mutex
	rows []map[string]any
}

func (s *memSink) Insert(ctx context.Context, table, token string, gz []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(zr)
	s.mu.Lock()
	defer s.mu.Unlock()
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			return err
		}
		s.rows = append(s.rows, m)
	}
	return sc.Err()
}

// withLog filtreye loglayıcı ekler; dönen fonksiyon loglayıcıyı kapatıp
// (kalanlar gönderilir) satırları qname'e göre döner.
func withLog(t *testing.T, a *AdFilter) func() map[string]map[string]any {
	t.Helper()
	sink := &memSink{}
	l, err := querylog.New(querylog.Config{Node: "dns-test", Sink: sink, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	a.Log = l
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	return func() map[string]map[string]any {
		time.Sleep(50 * time.Millisecond) // kuyruk okunsun
		cancel()
		<-done
		out := map[string]map[string]any{}
		for _, r := range sink.rows {
			out[r["qname"].(string)+"/"+r["qtype"].(string)] = r
		}
		return out
	}
}

func checkRow(t *testing.T, rows map[string]map[string]any, key string, want map[string]any) {
	t.Helper()
	r, ok := rows[key]
	if !ok {
		t.Errorf("%s loglanmadı", key)
		return
	}
	for k, v := range want {
		if r[k] != v {
			t.Errorf("%s: %s = %v, beklenen %v", key, k, r[k], v)
		}
	}
}

func TestQueryLogEntries(t *testing.T) {
	a := newFilter(t, unitConfig)
	collect := withLog(t, a)
	query(t, a, "10.0.0.1", "www.social.example", dns.TypeA, false)
	query(t, a, "10.0.0.50", "example.org", dns.TypeAAAA, false)
	query(t, a, "10.0.0.2", "social.example", dns.TypeA, false)
	query(t, a, "10.0.0.1", "dc1.corp.local", dns.TypeA, false) // muaf: loglanmaz
	query(t, a, "10.0.0.1", "use-application-dns.net", dns.TypeA, false)
	rows := collect()

	checkRow(t, rows, "www.social.example/A", map[string]any{"node": "dns-test", "client_ip": "::ffff:10.0.0.1",
		"action": "block", "reason": "default", "match_kind": "category", "matched": "social.example",
		"category": "social", "policy_id": 1.0, "rule_id": 0.0, "rcode": "NXDOMAIN", "username": "", "cname": ""})
	checkRow(t, rows, "example.org/AAAA", map[string]any{"client_ip": "::ffff:10.0.0.50", "action": "allow",
		"username": "ahmet", "reason": "user", "rule_id": 5.0, "policy_id": 2.0, "match_kind": "", "rcode": "NOERROR"})
	checkRow(t, rows, "social.example/A", map[string]any{"action": "block", "reason": "network", "rule_id": 2.0,
		"policy_id": 2.0, "rcode": "NOERROR"}) // zero_ip: 0.0.0.0 cevabı
	checkRow(t, rows, "use-application-dns.net/A", map[string]any{"action": "block", "match_kind": "canary",
		"category": "doh-canary", "rcode": "NXDOMAIN"})
	if _, ok := rows["dc1.corp.local/A"]; ok {
		t.Error("muaf domain log_exempt kapalıyken loglanmamalı")
	}
	if len(rows) != 4 {
		t.Errorf("%d satır: %v", len(rows), rows)
	}
}

func TestQueryLogExemptAndUpstream(t *testing.T) {
	a := newFilter(t, strings.Replace(unitConfig, "exempt: {domains: [corp.local]}", "exempt: {domains: [corp.local], log: true}", 1))
	a.Next = plugin.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		return dns.RcodeServerFailure, nil // upstream'e ulaşılamadı; CoreDNS SERVFAIL yazar
	})
	collect := withLog(t, a)
	query(t, a, "10.0.0.1", "dc1.corp.local", dns.TypeA, false)
	query(t, a, "10.0.0.1", "example.org", dns.TypeA, false)
	rows := collect()
	checkRow(t, rows, "dc1.corp.local/A", map[string]any{"action": "allow", "reason": "exempt", "match_kind": "exempt",
		"matched": "corp.local", "policy_id": 0.0, "rcode": "SERVFAIL"})
	checkRow(t, rows, "example.org/A", map[string]any{"action": "allow", "rcode": "SERVFAIL"})
}

func TestQueryLogCNAME(t *testing.T) {
	a := newFilter(t, cnameConfig)
	a.Next = cnameUpstream("edge.cdn.example", "x.tracker.example")
	collect := withLog(t, a)
	query(t, a, "10.0.0.1", "metrics.shop.example", dns.TypeA, false)
	query(t, a, "10.0.0.3", "metrics2.shop.example", dns.TypeA, false)
	query(t, a, "10.0.0.1", "allowed.example.org", dns.TypeA, false)
	rows := collect()
	checkRow(t, rows, "metrics.shop.example/A", map[string]any{"action": "block", "cname": "x.tracker.example",
		"match_kind": "category", "matched": "tracker.example", "category": "tracking", "rcode": "NXDOMAIN"})
	checkRow(t, rows, "metrics2.shop.example/A", map[string]any{"action": "allow", "cname": "", "rcode": "NOERROR",
		"rule_id": 3.0, "policy_id": 3.0})
	checkRow(t, rows, "allowed.example.org/A", map[string]any{"action": "allow", "match_kind": "whitelist",
		"matched": "allowed.example.org", "rcode": "NOERROR"})
}

func TestSetupParseLog(t *testing.T) {
	o, err := parse(caddy.NewTestController("dns", `adfilter {
 api x:8443
 ca_file /ca.pem
 on_unavailable fail_closed
 log_url https://filtre.example.internal:9443
 log_password_file /pw
 log_queue 5000
 log_batch 500
 log_flush 2s
 log_timeout 3s
 log_spool_dir /spool
 log_spool_max 512MB
}`))
	if err != nil {
		t.Fatal(err)
	}
	want := logOptions{url: "https://filtre.example.internal:9443", user: "adfilter_node", passwordFile: "/pw", queue: 5000, batch: 500,
		flush: 2 * time.Second, timeout: 3 * time.Second, spoolDir: "/spool", spoolMax: 512 << 20}
	if o.log != want {
		t.Errorf("%+v", o.log)
	}
	o, _ = parse(caddy.NewTestController("dns", "adfilter {\n api x:8443\n on_unavailable fail_closed\n}"))
	if o.log.url != "" || o.log.queue != 100000 || o.log.batch != 10000 || o.log.flush != time.Second || o.log.spoolMax != 1<<30 {
		t.Errorf("varsayılanlar: %+v", o.log)
	}
	for _, bad := range []string{"log_queue 10", "log_batch 0", "log_flush 1ms", "log_spool_max 10KB", "log_spool_max x",
		"log_timeout 0s", "log_url"} {
		if _, err := parse(caddy.NewTestController("dns", "adfilter {\n api x:8443\n on_unavailable fail_closed\n "+bad+"\n}")); err == nil {
			t.Errorf("%q kabul edilmemeli", bad)
		}
	}
	for in, want := range map[string]int64{"1GB": 1 << 30, "512mb": 512 << 20, "2048K": 2 << 20, "1048576": 1 << 20, "3 G": 3 << 30} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d %v", in, got, err)
		}
	}

	// log_url off: kapalı; parola dosyası eksikse setup hata verir.
	ctl := caddy.NewTestController("dns", "adfilter {\n api x:8443\n on_unavailable fail_closed\n log_url off\n}")
	if o, _ := parse(ctl); o == nil {
		t.Fatal("parse")
	} else if ql, err := setupLog(caddy.NewTestController("dns", ""), o); ql != nil || err != nil {
		t.Errorf("off: %v %v", ql, err)
	}
	o, _ = parse(caddy.NewTestController("dns", "adfilter {\n api x:8443\n on_unavailable fail_closed\n log_url https://ch:9443\n}"))
	if _, err := setupLog(caddy.NewTestController("dns", ""), o); err == nil {
		t.Error("log_password_file olmadan hata bekleniyordu")
	}
}

// BenchmarkServeDNSLogged: loglama açıkken engellenen sorgu (kuyruğa ekleme dahil).
func BenchmarkServeDNSLogged(b *testing.B) {
	a := newFilter(b, unitConfig)
	l, _ := querylog.New(querylog.Config{Sink: &memSink{}, QueueSize: 1 << 22, FlushInterval: time.Hour})
	a.Log = l
	req := new(dns.Msg)
	req.SetQuestion("img.www.social.example.", dns.TypeA)
	w := &test.ResponseWriter{RemoteIP: "10.0.0.50"}
	b.ReportAllocs()
	for b.Loop() {
		a.ServeDNS(context.Background(), w, req)
	}
}

// BenchmarkServeDNSLoggedAllowed: loglama açıkken izinli sorgu; ad engellenmeyen
// bir kategoride (log yolunda kategori araması dahil).
func BenchmarkServeDNSLoggedAllowed(b *testing.B) {
	a := newFilter(b, strings.Replace(unitConfig, "categories:\n", "categories:\n  - {name: news, domains: [news.example]}\n", 1))
	l, _ := querylog.New(querylog.Config{Sink: &memSink{}, QueueSize: 1 << 22, FlushInterval: time.Hour})
	a.Log = l
	req := new(dns.Msg)
	req.SetQuestion("img.www.news.example.", dns.TypeA)
	w := &test.ResponseWriter{RemoteIP: "10.0.0.1"}
	b.ReportAllocs()
	for b.Loop() {
		a.ServeDNS(context.Background(), w, req)
	}
}

// Kaynak port ve protokol her satırda; categories adın bulunduğu tüm
// kategorilerdir (izinli sorguda da), category yalnızca engelleyen kategori.
func TestQueryLogPortAndCategories(t *testing.T) {
	a := newFilter(t, strings.Replace(unitConfig, "categories:\n",
		"categories:\n  - {name: news, domains: [news.example, live.social.example]}\n", 1))
	collect := withLog(t, a)
	query(t, a, "10.0.0.1", "img.news.example", dns.TypeA, false)
	query(t, a, "10.0.0.1", "live.social.example", dns.TypeA, false)
	query(t, a, "10.0.0.1", "example.org", dns.TypeA, false)
	req := new(dns.Msg)
	req.SetQuestion("news.example.", dns.TypeAAAA)
	if _, err := a.ServeDNS(context.Background(), &test.ResponseWriter{RemoteIP: "10.0.0.1", TCP: true}, req); err != nil {
		t.Fatal(err)
	}
	rows := collect()
	checkRow(t, rows, "img.news.example/A", map[string]any{"action": "allow", "category": "", "src_port": 40212.0, "proto": "udp"})
	checkRow(t, rows, "news.example/AAAA", map[string]any{"action": "allow", "proto": "tcp"})
	checkRow(t, rows, "live.social.example/A", map[string]any{"action": "block", "category": "social"})
	cats := func(key string) string {
		v, _ := json.Marshal(rows[key]["categories"])
		return string(v)
	}
	for key, want := range map[string]string{
		"img.news.example/A":    `["news"]`,
		"news.example/AAAA":     `["news"]`,
		"live.social.example/A": `["news","social"]`, // kategori ID (tanım) sırasıyla
		"example.org/A":         `null`,              // kategorisiz: alan yazılmaz
	} {
		if got := cats(key); got != want {
			t.Errorf("%s categories = %s, beklenen %s", key, got, want)
		}
	}
}

// fixedAddrWriter, miekg/dns sunucusundaki gibi saklanan adresi döner
// (test.ResponseWriter her çağrıda yeni adres ayırır).
type fixedAddrWriter struct {
	test.ResponseWriter
	addr net.Addr
}

func (w *fixedAddrWriter) RemoteAddr() net.Addr { return w.addr }

// Port ve protokol okumak bellek ayırmaz.
func TestRemotePortNoAlloc(t *testing.T) {
	w := &fixedAddrWriter{addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 51234}}
	if p, proto := remotePort(w); p != 51234 || proto != "udp" {
		t.Fatal(p, proto)
	}
	if n := testing.AllocsPerRun(100, func() { remotePort(w) }); n != 0 {
		t.Errorf("%v alloc", n)
	}
	w.addr = &net.TCPAddr{IP: net.IPv6loopback, Port: 40000}
	if p, proto := remotePort(w); p != 40000 || proto != "tcp" {
		t.Fatal(p, proto)
	}
}
