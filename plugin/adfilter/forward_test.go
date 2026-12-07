package adfilter

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/config"
	"github.com/a1is3n/adfilter/internal/engine"
)

// fakeDNS 127.0.0.1'de her A sorgusuna addr ile cevap veren bir UDP/TCP DNS
// sunucusudur.
func fakeDNS(t *testing.T, addr string) (string, func()) {
	t.Helper()
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A: net.ParseIP(addr)}}
		w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	us, ts := &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: l, Handler: h}
	go us.ActivateAndServe()
	go ts.ActivateAndServe()
	stop := func() { us.Shutdown(); ts.Shutdown() }
	t.Cleanup(stop)
	return pc.LocalAddr().String(), stop
}

// Paneldeki yönlendirmeler: yönlendirilen domain filtrelenmeden kendi
// sunucusuna, diğerleri paneldeki dış DNS'e gider; dış DNS düşükse Corefile'daki
// forward'a (Next), yönlendirmenin sunucusu düşükse SERVFAIL'e düşülür.
func TestForwarders(t *testing.T) {
	partner, stopPartner := fakeDNS(t, "10.9.9.9")
	upstream, stopUpstream := fakeDNS(t, "192.0.2.53")
	f, err := config.Parse([]byte(`
default_policy: 1
categories:
  - {name: social, domains: [ortak.example, social.example]}
policies:
  - {id: 1, name: v, blocked_categories: [social]}
forwarders:
  - {domain: ortak.example, servers: ["` + partner + `"]}
upstreams: ["` + upstream + `"]
`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := f.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := &engine.Store{}
	st.Swap(snap)
	fw := &Forwarder{Store: st, HealthInterval: time.Hour,
		Next: plugin.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A: net.ParseIP("192.0.2.1")}}
			w.WriteMsg(m)
			return dns.RcodeSuccess, nil
		})}
	t.Cleanup(fw.stopAll)
	a := &AdFilter{Next: fw, Store: st, Now: time.Now}
	collect := withLog(t, a)

	answer := func(q string) (int, string) {
		t.Helper()
		_, m := query(t, a, "10.0.0.1", q, dns.TypeA, false)
		if m == nil {
			t.Fatalf("%s: cevap yok", q)
		}
		if len(m.Answer) == 0 {
			return m.Rcode, ""
		}
		return m.Rcode, m.Answer[0].(*dns.A).A.String()
	}
	if _, got := answer("www.ortak.example"); got != "10.9.9.9" {
		t.Errorf("yönlendirme (kategori engeli atlanmalı): %q", got)
	}
	if _, got := answer("example.org"); got != "192.0.2.53" {
		t.Errorf("paneldeki dış DNS: %q", got)
	}
	if rc, _ := answer("social.example"); rc != dns.RcodeNameError {
		t.Errorf("filtre yönlendirilmeyen adlarda çalışmalı: %d", rc)
	}

	stopUpstream()
	if _, got := answer("example.net"); got != "192.0.2.1" {
		t.Errorf("dış DNS düşükken Corefile forward'ı: %q", got)
	}
	stopPartner()
	// SERVFAIL'i CoreDNS sunucusu yazar (plugin hata ile döner).
	raw := func(q string) (int, error) {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(q), dns.TypeA)
		return a.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: "10.0.0.1"}), req)
	}
	if rc, err := raw("x.ortak.example"); rc != dns.RcodeServerFailure || err == nil {
		t.Errorf("yönlendirmenin sunucusu düşükken SERVFAIL olmalı: %d %v", rc, err)
	}
	// Sağlık: art arda başarısızlıktan sonra sunucular raporda düşük görünür.
	for range 3 {
		raw("y.ortak.example")
		raw("example.com")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h := fw.Health()
		if len(h) == 2 && h[0].Domain == "ortak.example" && h[0].Addr == partner && h[0].Down && h[1].Domain == "" && h[1].Down {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sağlık: %+v", h)
		}
		time.Sleep(50 * time.Millisecond)
	}

	rows := collect()
	checkRow(t, rows, "www.ortak.example/A", map[string]any{"action": "allow", "reason": "forwarded", "match_kind": "forwarded",
		"matched": "ortak.example", "upstream": partner, "rcode": "NOERROR", "category": ""})
	checkRow(t, rows, "example.org/A", map[string]any{"match_kind": "", "reason": "default"})
	if r := rows["example.org/A"]; r["upstream"] != nil {
		t.Errorf("yönlendirilmeyen sorguda upstream boş olmalı: %v", r)
	}
	if !strings.Contains(partner, "127.0.0.1:") {
		t.Fatal(partner)
	}
}
