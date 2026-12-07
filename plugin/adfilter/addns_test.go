package adfilter

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"

	coretest "github.com/coredns/coredns/test"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/corefileenv"
)

// adBlock, genişletilmiş Corefile'daki iç domain bloğunu (AD DNS forward)
// döner; sunucu bloğu başlığı test portuna çevrilir.
func adBlock(t *testing.T, corefile string) string {
	t.Helper()
	const head = "example.internal 10.in-addr.arpa {"
	i := strings.Index(corefile, head)
	if i < 0 {
		t.Fatal("iç domain bloğu yok")
	}
	j := strings.Index(corefile[i:], "\n}")
	if j < 0 {
		t.Fatal("iç domain bloğu kapanmıyor")
	}
	return "example.internal:0 10.in-addr.arpa:0 {\n    bind 127.0.0.1" + corefile[i+len(head):i+j+2]
}

// freeUDPAddr dinleyeni olmayan bir 127.0.0.1 adresi döner.
func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}

// Deploy Corefile'larındaki AD DNS bloğu: AD_DNS_1 cevap vermezken iç ad ve
// PTR AD_DNS_2'den çözülür (sequential), AD_DNS_1 dönünce sorgular ona geri
// döner. AD_DNS_POLICY verilmezse sequential'dır.
func TestADDNSFailover(t *testing.T) {
	dead := freeUDPAddr(t)
	dc2 := startUpstream(t)
	env := map[string]string{"ADFILTER_API": "adfilter-api:8443", "AD_DOMAIN": "example.internal", "AD_DNS_1": dead, "AD_DNS_2": dc2.addr}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	load := func(name string) string {
		b, err := os.ReadFile("../../deploy/" + name)
		if err != nil {
			t.Fatal(err)
		}
		s, err := corefileenv.Expand(string(b), lookup)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return s
	}
	block := adBlock(t, load("Corefile"))
	if !strings.Contains(block, "policy sequential") || !strings.Contains(block, "forward . "+dead+" "+dc2.addr) {
		t.Fatalf("AD DNS bloğu:\n%s", block)
	}
	if sb := adBlock(t, load("Corefile.static")); sb != block {
		t.Errorf("Corefile.static'teki AD DNS bloğu Corefile'dan farklı:\n%s\n---\n%s", sb, block)
	}

	inst, udp, _, err := coretest.CoreDNSServerAndPorts(block)
	if err != nil {
		t.Fatalf("CoreDNS başlatılamadı: %v\n%s", err, block)
	}
	t.Cleanup(func() { inst.Stop() })
	ask := func(name string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), qtype)
		r, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(m, udp)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}

	// AD_DNS_1 kapalı: iç ad ve PTR AD_DNS_2'den gelir (aynı istekte sıradakine geçer).
	if r := ask("pc1.example.internal", dns.TypeA); !answered(r) || dc2.count("pc1.example.internal") != 1 {
		t.Fatalf("iç ad yedekten çözülmedi: rcode %d, cevap %v, dc2 %d", r.Rcode, r.Answer, dc2.count("pc1.example.internal"))
	}
	if r := ask("5.43.43.10.in-addr.arpa", dns.TypePTR); r.Rcode != dns.RcodeSuccess || dc2.count("5.43.43.10.in-addr.arpa") != 1 {
		t.Fatalf("PTR yedekten çözülmedi: rcode %d, dc2 %d", r.Rcode, dc2.count("5.43.43.10.in-addr.arpa"))
	}

	// AD_DNS_1 döner: sağlık denetimi (5 sn) onu sağlıklı bulunca sıralı
	// politika yeniden ona yönlenir. Önbelleği (cache 60) aşmak için her
	// deneme ayrı ad sorar.
	dc1 := startUpstreamAt(t, dead)
	deadline := time.Now().Add(20 * time.Second)
	for i := 0; ; i++ {
		name := "geri" + string(rune('a'+i%26)) + "x.example.internal"
		if r := ask(name, dns.TypeA); !answered(r) {
			t.Fatalf("%s çözülmedi: %v", name, r)
		}
		if dc1.count(name) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("AD_DNS_1 döndü ama sorgular ona geri dönmedi")
		}
		time.Sleep(500 * time.Millisecond)
	}
}
