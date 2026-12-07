package querylog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/a1is3n/adfilter/internal/clickhouse"
)

type body struct {
	token string
	rows  []map[string]any
}

// fakeSink gönderilen gövdeleri saklar; fail ayarlıysa hata döner.
type fakeSink struct {
	mu     sync.Mutex
	fail   error
	bodies []body
	calls  int
}

func (s *fakeSink) Insert(ctx context.Context, table, token string, gz []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if table != Table {
		return fmt.Errorf("tablo %s", table)
	}
	if s.fail != nil {
		return s.fail
	}
	rows, err := decode(gz)
	if err != nil {
		return err
	}
	s.bodies = append(s.bodies, body{token, rows})
	return nil
}

func (s *fakeSink) setFail(err error) {
	s.mu.Lock()
	s.fail = err
	s.mu.Unlock()
}

// qnames gönderilen tüm satırların qname'lerini sırasıyla döner.
func (s *fakeSink) qnames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, b := range s.bodies {
		for _, r := range b.rows {
			out = append(out, r["qname"].(string))
		}
	}
	return out
}

func decode(gz []byte) ([]map[string]any, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, sc.Err()
}

func entry(i int) Entry {
	return Entry{TS: time.Date(2026, 10, 16, 9, 0, 0, i*int(time.Millisecond), time.UTC),
		ClientIP: netip.MustParseAddr("10.1.2.3"), QName: fmt.Sprintf("q%03d.example.com", i), QType: "A", RCode: "NOERROR"}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("zaman aşımı: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newLogger(t *testing.T, sink Sink, mod func(*Config)) *Logger {
	t.Helper()
	cfg := Config{Node: "dns1", Sink: sink, BatchSize: 3, FlushInterval: 30 * time.Millisecond,
		InsertTimeout: time.Second, SpoolDir: filepath.Join(t.TempDir(), "spool"),
		Infof: t.Logf, Warnf: t.Logf}
	if mod != nil {
		mod(&cfg)
	}
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func run(t *testing.T, l *Logger) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	return stop
}

func dropped(l *Logger, reason string) float64 {
	return testutil.ToFloat64(l.m.Dropped.WithLabelValues(reason))
}

func TestEncode(t *testing.T) {
	e := Entry{TS: time.Date(2026, 10, 16, 12, 30, 1, 123456789, time.FixedZone("TR", 3*3600)),
		ClientIP: netip.MustParseAddr("10.1.2.3"), Username: "ahmet", Group: "Muhasebe", QName: "ads.example.com",
		QType: "AAAA", Blocked: true, Reason: "group", MatchKind: "category", Matched: "example.com",
		CNAME: "tracker.example.net", Category: "ads", RuleID: 7, PolicyID: 3, RCode: "NXDOMAIN",
		Latency: 1500 * time.Microsecond, SrcPort: 51234, Proto: "udp", CategoryNames: []string{"ads", "news", "tracking"}}
	e.Categories.Add(2)
	e.Categories.Add(0)
	e2 := Entry{ClientIP: netip.MustParseAddr("2001:db8::1"), Latency: time.Hour, CategoryNames: e.CategoryNames}
	e2.Categories.Add(1)
	gz, err := encode("dns1", []Entry{e, e2, {}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := decode(gz)
	if err != nil || len(rows) != 3 {
		t.Fatalf("%v %v", rows, err)
	}
	want := map[string]any{"ts": "2026-10-16 09:30:01.123", "node": "dns1", "client_ip": "::ffff:10.1.2.3",
		"username": "ahmet", "grp": "Muhasebe", "qname": "ads.example.com", "qtype": "AAAA", "action": "block",
		"reason": "group", "match_kind": "category", "matched": "example.com", "cname": "tracker.example.net",
		"category": "ads", "rule_id": 7.0, "policy_id": 3.0, "rcode": "NXDOMAIN", "latency_ms": 1.0,
		"src_port": 51234.0, "proto": "udp"}
	for k, v := range want {
		if rows[0][k] != v {
			t.Errorf("%s = %v, beklenen %v", k, rows[0][k], v)
		}
	}
	if len(rows[0]) != len(want)+1 {
		t.Errorf("sütunlar: %v", rows[0])
	}
	// Kategoriler ID sırasıyla; tampon satırlar arasında paylaşılsa da her
	// satır kendi kümesini yazar.
	cats := func(i int) string { b, _ := json.Marshal(rows[i]["categories"]); return string(b) }
	if cats(0) != `["ads","tracking"]` || cats(1) != `["news"]` || cats(2) != `null` {
		t.Errorf("categories: %s %s %s", cats(0), cats(1), cats(2))
	}
	if rows[1]["client_ip"] != "2001:db8::1" || rows[1]["action"] != "allow" || rows[1]["latency_ms"] != 65535.0 ||
		rows[1]["src_port"] != 0.0 || rows[1]["proto"] != nil {
		t.Errorf("ikinci satır: %v", rows[1])
	}
}

func TestBatching(t *testing.T) {
	sink := &fakeSink{}
	l := newLogger(t, sink, nil)
	run(t, l)
	for i := range 7 {
		l.Log(entry(i))
	}
	waitFor(t, "7 satır", func() bool { return len(sink.qnames()) == 7 })
	sink.mu.Lock()
	sizes := []int{}
	tokens := map[string]bool{}
	for _, b := range sink.bodies {
		sizes = append(sizes, len(b.rows))
		tokens[b.token] = true
	}
	sink.mu.Unlock()
	// 3 ve 3 boyuttan, kalan 1 zaman aralığından.
	if fmt.Sprint(sizes) != "[3 3 1]" || len(tokens) != 3 {
		t.Errorf("gövdeler %v, token'lar %v", sizes, tokens)
	}
	if got := testutil.ToFloat64(l.m.Sent); got != 7 {
		t.Errorf("sent = %v", got)
	}
	if testutil.ToFloat64(l.m.Up) != 1 {
		t.Error("up 1 olmalı")
	}
}

func TestQueueFull(t *testing.T) {
	l := newLogger(t, &fakeSink{}, func(c *Config) { c.QueueSize = 2 })
	start := time.Now()
	for i := range 5 {
		l.Log(entry(i)) // Run yok: kuyruk boşalmıyor
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Error("Log bloklamamalı")
	}
	if got := dropped(l, DropQueueFull); got != 3 {
		t.Errorf("queue_full = %v", got)
	}
}

// ClickHouse'a ulaşılamazken gövdeler tampona yazılır; bağlantı gelince
// sırayla gönderilir, aradaki yeni kayıtlar da sırayı bozmaz.
func TestSpoolOutageOrder(t *testing.T) {
	sink := &fakeSink{fail: errors.New("bağlantı reddedildi")}
	l := newLogger(t, sink, nil)
	run(t, l)
	for i := range 9 {
		l.Log(entry(i))
	}
	waitFor(t, "3 gövde tamponda", func() bool { segs, _ := l.spool.list(); return len(segs) == 3 })
	if testutil.ToFloat64(l.m.Up) != 0 || testutil.ToFloat64(l.m.SpoolSegments) != 3 || testutil.ToFloat64(l.m.SpoolBytes) == 0 {
		t.Error("metrikler kesintiyi göstermeli")
	}
	if !l.down.Load() {
		t.Error("down olmalı")
	}
	sink.setFail(nil)
	for i := 9; i < 12; i++ {
		l.Log(entry(i))
	}
	waitFor(t, "12 satır", func() bool { return len(sink.qnames()) == 12 })
	got := sink.qnames()
	for i, q := range got {
		if q != entry(i).QName {
			t.Fatalf("sıra bozuk: %v", got)
		}
	}
	waitFor(t, "tampon boş", func() bool { segs, _ := l.spool.list(); return len(segs) == 0 && !l.down.Load() })
	if dropped(l, DropSpoolFull)+dropped(l, DropUnavailable)+dropped(l, DropQueueFull) != 0 {
		t.Error("kayıt düşmemeli")
	}
	if testutil.ToFloat64(l.m.Sent) != 12 || testutil.ToFloat64(l.m.InsertErrors) == 0 {
		t.Errorf("sent %v, errors %v", testutil.ToFloat64(l.m.Sent), testutil.ToFloat64(l.m.InsertErrors))
	}
}

// Tampon dolunca en eski gövdeler silinir ve sayılır.
func TestSpoolEviction(t *testing.T) {
	gz, _ := encode("dns1", []Entry{entry(0), entry(1), entry(2)})
	size := int64(len(gz))
	sink := &fakeSink{fail: errors.New("kapalı")}
	l := newLogger(t, sink, func(c *Config) { c.SpoolMax = 2*size + size/2 })
	for b := range 4 {
		l.flush(context.Background(), []Entry{entry(3 * b), entry(3*b + 1), entry(3*b + 2)})
	}
	segs, _ := l.spool.list()
	if len(segs) != 2 {
		t.Fatalf("tamponda %d gövde", len(segs))
	}
	if got := dropped(l, DropSpoolFull); got != 6 {
		t.Errorf("spool_full = %v", got)
	}
	// En yeniler kaldı.
	sink.setFail(nil)
	stop := run(t, l)
	waitFor(t, "6 satır", func() bool { return len(sink.qnames()) == 6 })
	stop()
	if q := sink.qnames(); q[0] != entry(6).QName || q[5] != entry(11).QName {
		t.Errorf("gönderilenler: %v", q)
	}

	// Tek başına sınırdan büyük gövde hiç yazılmaz.
	l2 := newLogger(t, &fakeSink{fail: errors.New("kapalı")}, func(c *Config) { c.SpoolMax = 10 })
	l2.flush(context.Background(), []Entry{entry(0)})
	if segs, _ := l2.spool.list(); len(segs) != 0 || dropped(l2, DropSpoolFull) != 1 {
		t.Errorf("büyük gövde: %d gövde, düşen %v", len(segs), dropped(l2, DropSpoolFull))
	}
}

func TestRejectedNotRetried(t *testing.T) {
	sink := &fakeSink{fail: &clickhouse.Error{Status: 400, Code: 27, Msg: "Cannot parse input"}}
	l := newLogger(t, sink, nil)
	l.flush(context.Background(), []Entry{entry(0), entry(1)})
	if segs, _ := l.spool.list(); len(segs) != 0 || l.down.Load() {
		t.Error("reddedilen gövde tampona yazılmamalı")
	}
	if dropped(l, DropRejected) != 2 {
		t.Errorf("rejected = %v", dropped(l, DropRejected))
	}
}

func TestNoSpool(t *testing.T) {
	sink := &fakeSink{fail: errors.New("kapalı")}
	l := newLogger(t, sink, func(c *Config) { c.SpoolDir = "" })
	l.flush(context.Background(), []Entry{entry(0), entry(1)})
	l.flush(context.Background(), []Entry{entry(2)})
	if dropped(l, DropUnavailable) != 3 || sink.calls != 2 {
		t.Errorf("unavailable = %v, deneme %d", dropped(l, DropUnavailable), sink.calls)
	}
}

// Önceki çalışmadan kalan gövdeler açılışta aynı token'larla gönderilir;
// yarım kalmış yazmalar ve tanınmayan dosyalar yok sayılır.
func TestLeftoverSpool(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	l1 := newLogger(t, &fakeSink{fail: errors.New("kapalı")}, func(c *Config) { c.SpoolDir = dir })
	l1.flush(context.Background(), []Entry{entry(0), entry(1)})
	segs, _ := l1.spool.list()
	if len(segs) != 1 {
		t.Fatal("tampona yazılmadı")
	}
	os.WriteFile(filepath.Join(dir, "bozuk.txt"), []byte("x"), 0o600)
	old := filepath.Join(dir, segs[0].name+".tmp")
	os.WriteFile(old, []byte("yarım"), 0o600)
	os.Chtimes(old, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))

	sink := &fakeSink{}
	l2 := newLogger(t, sink, func(c *Config) { c.SpoolDir = dir })
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("eski .tmp silinmeli")
	}
	run(t, l2)
	waitFor(t, "kalan gövde", func() bool { return len(sink.qnames()) == 2 })
	if sink.bodies[0].token != segs[0].token {
		t.Errorf("token değişti: %s != %s", sink.bodies[0].token, segs[0].token)
	}
	if _, err := os.Stat(filepath.Join(dir, "bozuk.txt")); err != nil {
		t.Error("tanınmayan dosyaya dokunulmamalı")
	}
}

func TestShutdownFlush(t *testing.T) {
	sink := &fakeSink{}
	l := newLogger(t, sink, func(c *Config) { c.FlushInterval = time.Hour; c.BatchSize = 100 })
	stop := run(t, l)
	for i := range 5 {
		l.Log(entry(i))
	}
	waitFor(t, "kuyruk okundu", func() bool { return len(l.ch) == 0 })
	stop()
	if got := sink.qnames(); len(got) != 5 {
		t.Errorf("kapanışta gönderilen: %v", got)
	}

	// Kapanışta ClickHouse'a ulaşılamazsa tampona yazılır.
	down := &fakeSink{fail: errors.New("kapalı")}
	l2 := newLogger(t, down, func(c *Config) { c.FlushInterval = time.Hour; c.BatchSize = 100 })
	stop2 := run(t, l2)
	l2.Log(entry(0))
	waitFor(t, "kuyruk okundu", func() bool { return len(l2.ch) == 0 })
	stop2()
	if segs, _ := l2.spool.list(); len(segs) != 1 || segs[0].rows != 1 {
		t.Errorf("tampon: %+v", segs)
	}
}

func TestParseSegment(t *testing.T) {
	s, ok := parseSegment("01760600000123456789-10000-abcdef0000000001" + spoolExt)
	if !ok || s.ts != 1760600000123456789 || s.rows != 10000 || s.token != "abcdef0000000001" {
		t.Errorf("%+v %v", s, ok)
	}
	for _, bad := range []string{"x.ndjson.gz", "1-2.ndjson.gz", "a-1-t.ndjson.gz", "1-x-t.ndjson.gz",
		"1-2-t.ndjson", "1-2-.ndjson.gz", "1--1-t.ndjson.gz"} {
		if _, ok := parseSegment(bad); ok {
			t.Errorf("%q kabul edilmemeli", bad)
		}
	}
}

func BenchmarkLog(b *testing.B) {
	l, _ := New(Config{Sink: &fakeSink{}, QueueSize: 1 << 24})
	e := entry(1)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		l.Log(e)
	}
}

// BenchmarkEncode: 1.000 kaydın gzip'li JSONEachRow gövdesine çevrilmesi.
func BenchmarkEncode(b *testing.B) {
	es := make([]Entry, 1000)
	for i := range es {
		es[i] = entry(i)
		es[i].Reason, es[i].PolicyID = "default", 1
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := encode("dns1", es); err != nil {
			b.Fatal(err)
		}
	}
}
