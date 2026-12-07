package adfilter

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/coredns/core/dnsserver"
	coretest "github.com/coredns/coredns/test"
	"github.com/miekg/dns"
)

// Uçtan uca testler gerçek bir CoreDNS örneği (adfilter → cache → forward) ve
// sahte bir upstream ile miekg/dns istemcisi kullanır.

func TestMain(m *testing.M) {
	dnsserver.Directives = InsertDirective(dnsserver.Directives)
	os.Exit(m.Run())
}

// upstream her A sorgusuna 192.0.2.1 döner ve ad başına sorgu sayısını tutar.
// "track" ile başlayan adları önce cdn.social.example'a CNAME'ler (CNAME gizleme).
type upstream struct {
	addr string
	mu   sync.Mutex
	hits map[string]int
	srv  *dns.Server
}

func startUpstream(t testing.TB) *upstream { return startUpstreamAt(t, "127.0.0.1:0") }

// startUpstreamAt sahte üst DNS sunucusunu verilen adreste başlatır.
func startUpstreamAt(t testing.TB, addr string) *upstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{addr: pc.LocalAddr().String(), hits: map[string]int{}}
	u.srv = &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		u.mu.Lock()
		u.hits[q.Name]++
		u.mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		owner := q.Name
		if strings.HasPrefix(q.Name, "track") {
			owner = "cdn.social.example."
			m.Answer = append(m.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
				Target: owner})
		}
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.IPv4(192, 0, 2, 1),
			})
		}
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	u.srv.NotifyStartedFunc = func() { close(started) }
	go u.srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { u.srv.Shutdown() })
	return u
}

func (u *upstream) count(name string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[dns.Fqdn(name)]
}

// e2eConfig: istemci 127.0.0.1 bir ip kuralıyla clientPolicy politikasına bağlanır.
func e2eConfig(clientPolicy int) string {
	return fmt.Sprintf(`
default_policy: 1
exempt: {domains: [corp.local]}
categories:
  - {name: social, domains: [social.example]}
policies:
  - {id: 1, name: serbest}
  - {id: 2, name: kısıtlı, blocked_categories: [social], blacklist: [corp.local, kara.example]}
rules:
  - {id: 1, type: ip, selector: 127.0.0.1, policy: %d}
`, clientPolicy)
}

type e2e struct {
	t        testing.TB
	cfg      string
	udp, tcp string
	up       *upstream
}

func startE2E(t testing.TB, withFilter bool, clientPolicy int) *e2e {
	t.Helper()
	return startE2EWith(t, withFilter, e2eConfig(clientPolicy))
}

func startE2EWith(t testing.TB, withFilter bool, config string) *e2e {
	t.Helper()
	e := &e2e{t: t, up: startUpstream(t), cfg: filepath.Join(t.TempDir(), "adfilter.yaml")}
	writeAtomic(t, e.cfg, config)
	af := ""
	if withFilter {
		af = fmt.Sprintf("adfilter %s {\n reload 100ms\n }", e.cfg)
	}
	corefile := fmt.Sprintf(`.:0 {
	bind 127.0.0.1
	%s
	cache 300
	forward . %s
}`, af, e.up.addr)
	inst, udp, tcp, err := coretest.CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatalf("CoreDNS başlatılamadı: %v", err)
	}
	t.Cleanup(func() { inst.Stop() })
	e.udp, e.tcp = udp, tcp
	return e
}

// writeAtomic dosyayı geçici dosya + rename ile yazar (yarım dosya okunmaz).
func writeAtomic(t testing.TB, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func (e *e2e) ask(name string, proto string) *dns.Msg {
	e.t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	c := &dns.Client{Net: proto, Timeout: 2 * time.Second}
	addr := e.udp
	if proto == "tcp" {
		addr = e.tcp
	}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		e.t.Fatalf("%s (%s): %v", name, proto, err)
	}
	return r
}

func answered(r *dns.Msg) bool {
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
		return false
	}
	a, ok := r.Answer[len(r.Answer)-1].(*dns.A)
	return ok && a.A.String() == "192.0.2.1"
}

// waitFor, yeniden yükleme sonrası koşul sağlanana kadar bekler.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("zaman aşımı: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestE2E(t *testing.T) {
	e := startE2E(t, true, 2)

	for _, proto := range []string{"udp", "tcp"} {
		if r := e.ask("www.example.org", proto); !answered(r) {
			t.Fatalf("%s: izinli domain cevaplanmalı: %v", proto, r)
		}
	}
	if n := e.up.count("www.example.org"); n != 1 {
		t.Fatalf("izinli cevap cache'lenmeli; upstream sorgu sayısı %d", n)
	}

	for _, proto := range []string{"udp", "tcp"} {
		r := e.ask("img.social.example", proto)
		if r.Rcode != dns.RcodeNameError {
			t.Fatalf("%s: engelli domain NXDOMAIN olmalı: %v", proto, r)
		}
	}
	if r := e.ask("kara.example", "udp"); r.Rcode != dns.RcodeNameError {
		t.Fatalf("kara liste: %v", r)
	}
	if n := e.up.count("img.social.example"); n != 0 {
		t.Fatalf("engelli sorgu upstream'e gitmemeli (%d)", n)
	}

	// Muaf iç domain, politika kara listesinde olsa bile upstream'e gider
	if r := e.ask("dc1.corp.local", "udp"); !answered(r) {
		t.Fatalf("muaf domain cevaplanmalı: %v", r)
	}

	// Canary her politikada NXDOMAIN
	if r := e.ask("use-application-dns.net", "udp"); r.Rcode != dns.RcodeNameError {
		t.Fatalf("canary: %v", r)
	}

	// Yeniden yükleme: istemci serbest politikaya geçer
	writeAtomic(t, e.cfg, e2eConfig(1))
	waitFor(t, "serbest politika yüklenmesi", func() bool { return answered(e.ask("img.social.example", "udp")) })

	// Geri kısıtlıya: cevap cache'te olsa bile engellenmeli (adfilter cache'ten önce)
	if e.up.count("img.social.example") != 1 {
		t.Fatal("cevap upstream'den alınıp cache'lenmiş olmalı")
	}
	writeAtomic(t, e.cfg, e2eConfig(2))
	waitFor(t, "kısıtlı politika yüklenmesi", func() bool {
		return e.ask("img.social.example", "udp").Rcode == dns.RcodeNameError
	})

	// Geçersiz yapılandırma: önceki (kısıtlı) yapılandırmayla devam edilir
	writeAtomic(t, e.cfg, "default_policy: 42\n")
	time.Sleep(400 * time.Millisecond) // birkaç yeniden yükleme turu
	if r := e.ask("img.social.example", "udp"); r.Rcode != dns.RcodeNameError {
		t.Fatalf("geçersiz dosyada eski yapılandırma korunmalı: %v", r)
	}
	if r := e.ask("www.example.org", "udp"); !answered(r) {
		t.Fatalf("geçersiz dosyada servis devam etmeli: %v", r)
	}
}

// TestE2ECNAMECloaking: CNAME zincirindeki engelli isim, cevap upstream'den de
// cache'ten de gelse sorguyu engeller.
func TestE2ECNAMECloaking(t *testing.T) {
	e := startE2E(t, true, 2) // kısıtlı: social engelli

	// Cache'te olmayan cevap: upstream'den gelir, CNAME hedefi engelli
	if r := e.ask("track1.shop.example", "udp"); r.Rcode != dns.RcodeNameError {
		t.Fatalf("CNAME ile engellenmeli: %v", r)
	}
	if e.up.count("track1.shop.example") != 1 {
		t.Fatal("sorgu adı izinli olduğu için upstream'e gitmeli")
	}

	// Serbest politikaya geç: cevap izinli döner ve cache'lenir
	writeAtomic(t, e.cfg, e2eConfig(1))
	waitFor(t, "serbest politika", func() bool { return answered(e.ask("track2.shop.example", "udp")) })
	if r := e.ask("track2.shop.example", "tcp"); len(r.Answer) != 2 || r.Answer[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("serbest politikada CNAME zinciri olduğu gibi dönmeli: %v", r)
	}
	n := e.up.count("track2.shop.example")

	// Kısıtlıya dön: aynı cevap artık cache'ten gelir ama yine engellenmeli
	writeAtomic(t, e.cfg, e2eConfig(2))
	waitFor(t, "kısıtlı politika", func() bool {
		return e.ask("img.social.example", "udp").Rcode == dns.RcodeNameError
	})
	for _, proto := range []string{"udp", "tcp"} {
		if r := e.ask("track2.shop.example", proto); r.Rcode != dns.RcodeNameError {
			t.Fatalf("%s: cache'ten gelen CNAME cevabı engellenmeli: %v", proto, r)
		}
	}
	if got := e.up.count("track2.shop.example"); got != n {
		t.Fatalf("cevap cache'ten gelmeliydi: upstream sorgu sayısı %d -> %d", n, got)
	}

	// EDE ile tetikleyen CNAME görünür
	m := new(dns.Msg)
	m.SetQuestion("track2.shop.example.", dns.TypeA)
	m.SetEdns0(1232, false)
	r, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(m, e.udp)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range r.IsEdns0().Option {
		if ede, ok := o.(*dns.EDNS0_EDE); ok && strings.Contains(ede.ExtraText, "cname cdn.social.example") {
			found = true
		}
	}
	if !found {
		t.Fatalf("EDE tetikleyen CNAME'i göstermeli: %v", r)
	}
}

// TestLoad, spec'teki performans hedefini ölçer: 5.000 sorgu/sn'de cache'li
// cevaplarda adfilter'ın eklediği p99 gecikme < 5 ms. Uzun sürdüğü için yalnızca
// ADFILTER_LOAD=1 ile çalışır:
//
//	ADFILTER_LOAD=1 go test -run TestLoad -v ./plugin/adfilter/
//
// ADFILTER_LOAD_LISTS=<dizin> verilirse dizindeki her <kategori>.txt gerçek
// kategori listesi olarak yüklenir (ör. UT1 ve Hagezi listeleri); politika
// hepsini engeller ve sorguların %10'u bu listelerden örneklenir.
//
// ADFILTER_LOAD_ADDR=<host:port> verilirse yük çalışan bir düğüme (ör.
// compose'daki adfilter-dns) uygulanır; karşılaştırma yapılmaz, gecikme
// dağılımı ve başarısız sorgular raporlanır.
func TestLoad(t *testing.T) {
	if os.Getenv("ADFILTER_LOAD") == "" {
		t.Skip("ADFILTER_LOAD=1 ile çalıştırın")
	}
	const (
		qps      = 5000
		duration = 10 * time.Second
	)
	names := make([]string, 0, 1000)
	for i := 0; i < 900; i++ {
		names = append(names, fmt.Sprintf("host%d.example.org.", i))
	}
	cfg := e2eConfig(2)
	if dir := os.Getenv("ADFILTER_LOAD_LISTS"); dir != "" {
		var blocked []string
		cfg, blocked = loadListsConfig(t, dir, 100)
		names = append(names, blocked...)
	} else {
		for i := 0; i < 100; i++ {
			names = append(names, fmt.Sprintf("x%d.social.example.", i)) // %10 engelli
		}
	}

	if addr := os.Getenv("ADFILTER_LOAD_ADDR"); addr != "" {
		lat := loadRun(t, addr, names, qps, duration) // ilk tur cache'i ısıtır
		lat = loadRun(t, addr, names, qps, duration)
		p := func(q float64) time.Duration { return lat[int(float64(len(lat)-1)*q)] }
		t.Logf("%s: n=%d p50=%v p99=%v p99.9=%v", addr, len(lat), p(.5), p(.99), p(.999))
		if min := int(float64(qps) * duration.Seconds() * 0.95); len(lat) < min {
			t.Errorf("hedef hız tutturulamadı: %d sorgu (beklenen >= %d)", len(lat), min)
		}
		return
	}
	run := func(withFilter bool) []time.Duration {
		start := time.Now()
		e := startE2EWith(t, withFilter, cfg)
		if withFilter {
			t.Logf("CoreDNS + adfilter açıldı: %v", time.Since(start).Round(time.Millisecond))
			var ms runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&ms)
			t.Logf("canlı heap (test süreci, listeler dahil): %d MB", ms.HeapAlloc>>20)
		}
		// cache'i ısıt; engellenenler cevaplanmamalı
		nblocked := 0
		for _, n := range names {
			if r := e.ask(n, "udp"); r.Rcode == dns.RcodeNameError {
				nblocked++
			}
		}
		if withFilter && nblocked < len(names)-900 {
			t.Errorf("engellenen %d, beklenen >= %d", nblocked, len(names)-900)
		}
		return loadRun(t, e.udp, names, qps, duration)
	}
	base := run(false)
	filtered := run(true)

	p := func(l []time.Duration, q float64) time.Duration { return l[int(float64(len(l)-1)*q)] }
	t.Logf("filtresiz: n=%d p50=%v p99=%v p99.9=%v", len(base), p(base, .5), p(base, .99), p(base, .999))
	t.Logf("adfilter : n=%d p50=%v p99=%v p99.9=%v", len(filtered), p(filtered, .5), p(filtered, .99), p(filtered, .999))
	extra := p(filtered, .99) - p(base, .99)
	t.Logf("adfilter'ın eklediği p99 gecikme: %v (hedef < 5ms)", extra)
	if extra >= 5*time.Millisecond {
		t.Errorf("p99 ek gecikme hedefi aşıldı: %v", extra)
	}
	if min := int(float64(qps) * duration.Seconds() * 0.95); len(filtered) < min {
		t.Errorf("hedef hız tutturulamadı: %d sorgu (beklenen >= %d)", len(filtered), min)
	}
}

// loadListsConfig dizindeki listelerden yapılandırma üretir ve listelerden
// sample kadar engellenecek ad seçer (kategorilere eşit dağıtılır).
func loadListsConfig(t *testing.T, dir string, sample int) (string, []string) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	if len(files) == 0 {
		t.Fatalf("%s: liste yok", dir)
	}
	var cats, names, blocked []string
	total := 0
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".txt")
		abs, _ := filepath.Abs(f)
		cats = append(cats, fmt.Sprintf("  - {name: %s, files: [%q]}", name, abs))
		names = append(names, name)
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		n, want := 0, sample/len(files)+1
		for sc.Scan() {
			total++
			d := strings.TrimSpace(sc.Text())
			if d != "" && net.ParseIP(d) == nil && !strings.ContainsAny(d, "/*:") && n < want && len(blocked) < sample && total%997 == 0 {
				blocked = append(blocked, "www."+d+".")
				n++
			}
		}
		fh.Close()
	}
	t.Logf("gerçek listeler: %d kategori, %d satır", len(files), total)
	return fmt.Sprintf(`
default_policy: 1
categories:
%s
policies:
  - {id: 1, name: serbest}
  - {id: 2, name: kısıtlı, blocked_categories: [%s]}
rules:
  - {id: 1, type: ip, selector: 127.0.0.1, policy: 2}
`, strings.Join(cats, "\n"), strings.Join(names, ", ")), blocked
}

// loadRun açık döngüde (gönderim zamanı cevaba bağlı değil) sabit hızda sorgu
// gönderir ve gecikmeleri sıralı döner. Her işçi kendi UDP bağlantısını kullanır.
func loadRun(t *testing.T, addr string, names []string, qps int, d time.Duration) []time.Duration {
	const workers = 64
	total := int(float64(qps) * d.Seconds())
	interval := time.Second / time.Duration(qps)
	start := time.Now().Add(50 * time.Millisecond)

	var next atomic.Int64
	var failed atomic.Int64
	lat := make([][]time.Duration, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			conn, err := dns.Dial("udp", addr)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			m := new(dns.Msg)
			for {
				i := int(next.Add(1) - 1)
				if i >= total {
					return
				}
				due := start.Add(time.Duration(i) * interval)
				if s := time.Until(due); s > 0 {
					time.Sleep(s)
				}
				m.SetQuestion(names[i%len(names)], dns.TypeA)
				m.Id = dns.Id()
				t0 := time.Now()
				conn.SetDeadline(t0.Add(2 * time.Second))
				if err := conn.WriteMsg(m); err != nil {
					failed.Add(1)
					continue
				}
				if _, err := conn.ReadMsg(); err != nil {
					failed.Add(1)
					continue
				}
				lat[w] = append(lat[w], time.Since(t0))
			}
		}(w)
	}
	wg.Wait()
	all := slices.Concat(lat...)
	slices.Sort(all)
	if f := failed.Load(); f > 0 {
		t.Logf("%d sorgu başarısız/zaman aşımı", f)
	}
	return all
}
