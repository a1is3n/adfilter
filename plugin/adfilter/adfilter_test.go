package adfilter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/config"
	"github.com/a1is3n/adfilter/internal/engine"
)

const unitConfig = `
default_policy: 1
filter_fqdn: filtre.corp.local
block_page: {host: engel.corp.local, ipv4: 10.0.0.10, ipv6: "fd00::10"}
block_ttl: 30
exempt: {domains: [corp.local]}
categories:
  - {name: social, domains: [social.example]}
policies:
  - {id: 1, name: nx, blocked_categories: [social, doh-bypass], blacklist: [corp.local.evil]}
  - {id: 2, name: zero, blocked_categories: [social], block_response: zero_ip}
  - {id: 3, name: page, blocked_categories: [social], block_response: block_page}
  - {id: 4, name: page4, blocked_categories: [social], block_response: block_page}
rules:
  - {id: 2, type: ip, selector: 10.0.0.2, policy: 2}
  - {id: 3, type: ip, selector: 10.0.0.3, policy: 3}
  - {id: 5, type: user, selector: ahmet, policy: 2}
sessions:
  - {ip: 10.0.0.50, username: ahmet, groups: [IT]}
`

func newFilter(t testing.TB, y string) *AdFilter {
	t.Helper()
	f, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := f.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := &engine.Store{}
	st.Swap(snap)
	return &AdFilter{Next: test.NextHandler(dns.RcodeSuccess, nil), Store: st, Now: time.Now}
}

func query(t testing.TB, a *AdFilter, client, name string, qtype uint16, edns bool) (int, *dns.Msg) {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), qtype)
	if edns {
		req.SetEdns0(1232, false)
	}
	rec := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: client})
	rc, err := a.ServeDNS(context.Background(), rec, req)
	if err != nil {
		t.Fatalf("%s %s: %v", client, name, err)
	}
	return rc, rec.Msg
}

func TestServeDNS(t *testing.T) {
	a := newFilter(t, unitConfig)

	type exp struct {
		passed bool // sonraki plugin'e geçti mi
		rcode  int
		answer string // beklenen tek A/AAAA cevabı, "" => cevap yok
		soa    bool
	}
	cases := []struct {
		name, client, q string
		qt              uint16
		want            exp
	}{
		{"izinli domain", "10.0.0.1", "example.org", dns.TypeA, exp{passed: true}},
		{"NXDOMAIN politika", "10.0.0.1", "www.social.example", dns.TypeA, exp{rcode: dns.RcodeNameError, soa: true}},
		{"NXDOMAIN tüm tiplerde", "10.0.0.1", "social.example", dns.TypeMX, exp{rcode: dns.RcodeNameError, soa: true}},
		{"büyük harf qname", "10.0.0.1", "WWW.Social.Example", dns.TypeA, exp{rcode: dns.RcodeNameError, soa: true}},
		{"zero_ip A", "10.0.0.2", "social.example", dns.TypeA, exp{answer: "0.0.0.0"}},
		{"zero_ip AAAA", "10.0.0.2", "social.example", dns.TypeAAAA, exp{answer: "::"}},
		{"zero_ip HTTPS => NODATA", "10.0.0.2", "social.example", dns.TypeHTTPS, exp{soa: true}},
		{"block_page A", "10.0.0.3", "social.example", dns.TypeA, exp{answer: "10.0.0.10"}},
		{"block_page AAAA", "10.0.0.3", "social.example", dns.TypeAAAA, exp{answer: "fd00::10"}},
		{"block_page TXT => NODATA", "10.0.0.3", "social.example", dns.TypeTXT, exp{soa: true}},
		{"oturumlu kullanıcı kuralı", "10.0.0.50", "social.example", dns.TypeA, exp{answer: "0.0.0.0"}},
		{"IPv4-mapped istemci", "::ffff:10.0.0.50", "social.example", dns.TypeA, exp{answer: "0.0.0.0"}},
		{"IPv6 istemci varsayılan", "fd00::99", "social.example", dns.TypeA, exp{rcode: dns.RcodeNameError, soa: true}},
		{"muaf iç domain", "10.0.0.1", "dc1.corp.local", dns.TypeA, exp{passed: true}},
		{"muaf filtre FQDN", "10.0.0.1", "filtre.corp.local", dns.TypeA, exp{passed: true}},
		{"muaf block page", "10.0.0.1", "engel.corp.local", dns.TypeA, exp{passed: true}},
		{"muaf benzeri ama değil", "10.0.0.1", "corp.local.evil", dns.TypeA, exp{rcode: dns.RcodeNameError, soa: true}},
		{"DoH canary", "10.0.0.2", "use-application-dns.net", dns.TypeA, exp{rcode: dns.RcodeNameError, soa: true}},
		{"doh-bypass", "10.0.0.1", "dns.google", dns.TypeA, exp{rcode: dns.RcodeNameError, soa: true}},
		{"kök sorgusu", "10.0.0.1", ".", dns.TypeNS, exp{passed: true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rc, m := query(t, a, c.client, c.q, c.qt, false)
			if c.want.passed {
				if m != nil {
					t.Fatalf("sonraki plugin'e geçmeliydi, cevap yazıldı: %v", m)
				}
				return
			}
			if m == nil {
				t.Fatal("engelleme cevabı yazılmadı")
			}
			if rc != c.want.rcode || m.Rcode != c.want.rcode {
				t.Fatalf("rcode %d/%d want %d", rc, m.Rcode, c.want.rcode)
			}
			if !m.Response || len(m.Question) != 1 || !m.RecursionAvailable {
				t.Fatalf("cevap başlığı hatalı: %v", m)
			}
			if c.want.answer == "" && len(m.Answer) != 0 {
				t.Fatalf("cevap beklenmiyordu: %v", m.Answer)
			}
			if c.want.answer != "" {
				if len(m.Answer) != 1 {
					t.Fatalf("tek cevap bekleniyordu: %v", m.Answer)
				}
				var got string
				switch rr := m.Answer[0].(type) {
				case *dns.A:
					got = rr.A.String()
				case *dns.AAAA:
					got = rr.AAAA.String()
				}
				if got != c.want.answer || m.Answer[0].Header().Ttl != 30 ||
					m.Answer[0].Header().Name != m.Question[0].Name {
					t.Fatalf("cevap %v want %s ttl 30", m.Answer[0], c.want.answer)
				}
			}
			if c.want.soa {
				if len(m.Ns) != 1 || m.Ns[0].Header().Rrtype != dns.TypeSOA || m.Ns[0].(*dns.SOA).Minttl != 30 {
					t.Fatalf("negatif cache için SOA bekleniyordu: %v", m.Ns)
				}
			}
		})
	}
}

func TestServeDNSExtendedError(t *testing.T) {
	a := newFilter(t, unitConfig)
	_, m := query(t, a, "10.0.0.1", "social.example", dns.TypeA, true)
	opt := m.IsEdns0()
	if opt == nil {
		t.Fatal("EDNS isteğine OPT ile cevap verilmeli")
	}
	var ede *dns.EDNS0_EDE
	for _, o := range opt.Option {
		if e, ok := o.(*dns.EDNS0_EDE); ok {
			ede = e
		}
	}
	if ede == nil || ede.InfoCode != dns.ExtendedErrorCodeFiltered || !strings.Contains(ede.ExtraText, "social") {
		t.Fatalf("RFC 8914 Filtered EDE bekleniyordu: %v", opt)
	}
	// EDNS'siz isteğe OPT eklenmez
	if _, m := query(t, a, "10.0.0.1", "social.example", dns.TypeA, false); m.IsEdns0() != nil {
		t.Fatal("EDNS'siz istekte OPT olmamalı")
	}
}

func TestServeDNSNoSnapshot(t *testing.T) {
	a := &AdFilter{Next: test.NextHandler(dns.RcodeSuccess, nil), Store: &engine.Store{}, Now: time.Now}
	req := new(dns.Msg)
	req.SetQuestion("example.org.", dns.TypeA)
	rc, err := a.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{}), req)
	if err == nil || rc != dns.RcodeServerFailure {
		t.Fatalf("snapshot yokken SERVFAIL beklenir: rc=%d err=%v", rc, err)
	}
}

func TestInsertDirective(t *testing.T) {
	in := []string{"metadata", "acl", "cache", "forward"}
	out := InsertDirective(in)
	if strings.Join(out, ",") != "metadata,acl,adfilter,cache,adforward,forward" {
		t.Fatalf("got %v", out)
	}
	if strings.Join(in, ",") != "metadata,acl,cache,forward" {
		t.Fatal("girdi değiştirilmemeli")
	}
	if again := InsertDirective(out); len(again) != len(out) {
		t.Fatal("ikinci ekleme etkisiz olmalı")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("cache yoksa panic beklenir")
		}
	}()
	InsertDirective([]string{"forward"})
}

func TestSetupParse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(path, []byte(unitConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	good := []struct {
		in       string
		interval time.Duration
	}{
		{"adfilter " + path, 5 * time.Second},
		{"adfilter {\n config " + path + "\n reload 250ms\n}", 250 * time.Millisecond},
		{"adfilter /ezilir {\n config " + path + "\n}", 5 * time.Second},
	}
	for _, g := range good {
		o, err := parse(caddy.NewTestController("dns", g.in))
		if err != nil || o.configPath != path || o.reload != g.interval {
			t.Errorf("%q: %+v err=%v", g.in, o, err)
		}
	}
	o, err := parse(caddy.NewTestController("dns", "adfilter {\n api filtre.example.internal:8443\n token_file /t\n ca_file /ca.pem\n state_dir /s\n node_name dns1\n startup_timeout 5s\n max_age 2h\n emergency_config /e.yaml\n}"))
	if err != nil || o.api != "filtre.example.internal:8443" || o.tokenFile != "/t" || o.caFile != "/ca.pem" ||
		o.stateDir != "/s" || o.nodeName != "dns1" || o.startupTimeout != 5*time.Second || o.maxAge != 2*time.Hour ||
		o.onUnavailable != failOpen || o.emergencyPath != "/e.yaml" {
		t.Fatalf("api modu: %+v %v", o, err)
	}
	if o, err := parse(caddy.NewTestController("dns", "adfilter {\n api x:8443\n on_unavailable fail_closed\n}")); err != nil || o.onUnavailable != failClosed {
		t.Fatalf("fail_closed: %+v %v", o, err)
	}
	bad := []string{
		"adfilter",
		"adfilter a b",
		"adfilter " + path + " {\n reload 10ms\n}",
		"adfilter " + path + " {\n reload x\n}",
		"adfilter " + path + " {\n bilinmeyen 1\n}",
		"adfilter " + path + " {\n config\n}",
		"adfilter " + path + " {\n config a b\n}",
		"adfilter " + path + "\nadfilter " + path,
		"adfilter " + path + " {\n api x:8443\n}",
		"adfilter {\n api x:8443\n startup_timeout 1ms\n emergency_config /e\n}",
		"adfilter {\n api x:8443\n}", // fail_open varsayılan, emergency_config yok
		"adfilter {\n api x:8443\n on_unavailable belki\n emergency_config /e\n}",
		"adfilter " + path + " {\n emergency_config /e\n}",
	}
	for _, b := range bad {
		if _, err := parse(caddy.NewTestController("dns", b)); err == nil {
			t.Errorf("%q: hata bekleniyordu", b)
		}
	}
	// setup: geçersiz yapılandırma dosyası başlatmayı durdurur
	badPath := filepath.Join(dir, "bad.yaml")
	os.WriteFile(badPath, []byte("default_policy: 7\n"), 0o644)
	if err := setup(caddy.NewTestController("dns", "adfilter "+badPath)); err == nil {
		t.Error("geçersiz yapılandırmada setup hata vermeli")
	}
	if err := setup(caddy.NewTestController("dns", "adfilter "+path)); err != nil {
		t.Errorf("setup: %v", err)
	}
}

func BenchmarkServeDNS(b *testing.B) {
	a := newFilter(b, unitConfig)
	for _, bc := range []struct{ name, client, q string }{
		{"izinli", "10.0.0.50", "www.example.org"},
		{"engelli", "10.0.0.50", "img.www.social.example"},
		{"muaf", "10.0.0.50", "dc1.corp.local"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			req := new(dns.Msg)
			req.SetQuestion(dns.Fqdn(bc.q), dns.TypeA)
			w := &test.ResponseWriter{RemoteIP: bc.client}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				a.ServeDNS(context.Background(), w, req)
			}
		})
	}
}
