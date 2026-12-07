package adfilter

import (
	"os"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/corefileenv"
	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/filter"
)

// Varsayılan politika yalnızca beyaz liste modunda: oturumsuz istemci iç
// domaini, ters DNS'i ve filtre FQDN'ini (heartbeat) çözebilir; beyaz listede
// olmayan her ad engellenir ve logda not_allowlisted olarak ayırt edilir.
const allowlistConfig = `
default_policy: 1
filter_fqdn: filtre.example.internal
exempt: {domains: [example.internal, in-addr.arpa, ip6.arpa]}
policies:
  - {id: 1, name: varsayılan, allowlist_only: true, whitelist: [windowsupdate.com, time.windows.com]}
  - {id: 2, name: serbest}
rules:
  - {id: 2, type: ip, selector: 10.0.0.2, policy: 2}
`

func TestAllowlistOnlyDefaultPolicy(t *testing.T) {
	a := newFilter(t, allowlistConfig)
	collect := withLog(t, a)
	for _, c := range []struct {
		client, q string
		qt        uint16
		passed    bool
	}{
		{"10.0.0.99", "dc1.example.internal", dns.TypeA, true},
		{"10.0.0.99", "filtre.example.internal", dns.TypeA, true},
		{"10.0.0.99", "13.43.43.10.in-addr.arpa", dns.TypePTR, true},
		{"10.0.0.99", "1.0.0.127.in-addr.arpa", dns.TypePTR, true},
		{"10.0.0.99", "_ldap._tcp.dc._msdcs.example.internal", dns.TypeSRV, true},
		{"10.0.0.99", "dl.delivery.mp.windowsupdate.com", dns.TypeA, true},
		{"10.0.0.99", "time.windows.com", dns.TypeA, true},
		{"10.0.0.99", "example.org", dns.TypeA, false},
		{"10.0.0.99", "windows.com", dns.TypeA, false},
		{"10.0.0.2", "example.net", dns.TypeA, true}, // IP kuralı: serbest politika
	} {
		rc, m := query(t, a, c.client, c.q, c.qt, false)
		passed := m == nil // test.NextHandler cevap yazmaz
		if passed != c.passed {
			t.Errorf("%s %s: geçti=%v, beklenen %v (rcode %d)", c.client, c.q, passed, c.passed, rc)
		}
		if !c.passed && (m == nil || m.Rcode != dns.RcodeNameError) {
			t.Errorf("%s: NXDOMAIN bekleniyordu: %v", c.q, m)
		}
	}
	rows := collect()
	checkRow(t, rows, "example.org/A", map[string]any{"client_ip": "::ffff:10.0.0.99", "action": "block",
		"reason": "default", "match_kind": "not_allowlisted", "category": "not-allowlisted", "matched": "", "rcode": "NXDOMAIN"})
	checkRow(t, rows, "time.windows.com/A", map[string]any{"action": "allow", "match_kind": "whitelist", "matched": "time.windows.com"})
	for k := range rows {
		if strings.Contains(k, "example.internal") || strings.Contains(k, "arpa") {
			t.Errorf("muaf ad loglanmamalı: %s", k)
		}
	}
}

// Üretim Corefile'ında iç domain ve 10.in-addr.arpa, adfilter'in olmadığı ayrı
// bir sunucu bloğuyla doğrudan AD DNS'e gider (filtre ve beyaz liste modu
// uygulanmaz); filtre FQDN'i de iç domainin altındadır.
func TestDeployCorefileInternalZones(t *testing.T) {
	b, err := os.ReadFile("../../deploy/Corefile")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"ADFILTER_API": "filtre.example.internal:8443", "AD_DOMAIN": "example.internal", "AD_DNS_1": "10.0.0.10"}
	s, err := corefileenv.Expand(string(b), func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	head, block, ok := strings.Cut(s, "\nexample.internal 10.in-addr.arpa {\n")
	if !ok {
		t.Fatalf("iç bölge bloğu yok:\n%s", s)
	}
	block, _, _ = strings.Cut(block, "\n}")
	if strings.Contains(block, "adfilter") || !strings.Contains(block, "forward . 10.0.0.10") {
		t.Errorf("iç bölge bloğu: %s", block)
	}
	if strings.Contains(head, "adfilter {") {
		t.Error("iç bölge bloğu adfilter'li bloktan önce gelmeli")
	}
}

// Temel beyaz liste önerisi geçerli domainlerden oluşur ve politikada derlenir.
func TestBaseAllowlistFile(t *testing.T) {
	b, err := os.ReadFile("../../deploy/allowlist/windows-temel.txt")
	if err != nil {
		t.Fatal(err)
	}
	list := strings.Fields(string(b))
	if len(list) < 40 {
		t.Fatalf("%d girdi", len(list))
	}
	if _, err := filter.Compile(filter.Policy{ID: 1, AllowlistOnly: true, Whitelist: list}, domain.NewBuilder().Build(), nil); err != nil {
		t.Fatal(err)
	}
}
