package adfilter

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

const cnameConfig = `
default_policy: 1
exempt: {domains: [corp.local]}
block_page: {ipv4: 10.0.0.10}
categories:
  - {name: tracking, domains: [tracker.example]}
policies:
  - {id: 1, name: nx, blocked_categories: [tracking], whitelist: [allowed.example.org, ok.tracker.example]}
  - {id: 2, name: page, blocked_categories: [tracking], block_response: block_page}
  - {id: 3, name: serbest}
rules:
  - {id: 2, type: ip, selector: 10.0.0.2, policy: 2}
  - {id: 3, type: ip, selector: 10.0.0.3, policy: 3}
`

// cnameUpstream, sorgu adını verilen zincire CNAME'leyip son halkaya A döner.
func cnameUpstream(chain ...string) plugin.Handler {
	return plugin.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		m := new(dns.Msg)
		m.SetReply(r)
		owner := r.Question[0].Name
		for _, target := range chain {
			m.Answer = append(m.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
				Target: dns.Fqdn(target)})
			owner = dns.Fqdn(target)
		}
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 1)})
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})
}

func TestServeDNSCNAMECloaking(t *testing.T) {
	cases := []struct {
		name, client, q string
		chain           []string
		blocked         bool
		rcode           int
		answer          string
	}{
		{"zincir sonunda engelli", "10.0.0.1", "metrics.shop.example", []string{"edge.cdn.example", "x.tracker.example"}, true, dns.RcodeNameError, ""},
		{"zincir ortasında engelli", "10.0.0.1", "metrics.shop.example", []string{"x.tracker.example", "edge.cdn.example"}, true, dns.RcodeNameError, ""},
		{"block_page politikası", "10.0.0.2", "metrics.shop.example", []string{"x.tracker.example"}, true, dns.RcodeSuccess, "10.0.0.10"},
		{"serbest politika", "10.0.0.3", "metrics.shop.example", []string{"x.tracker.example"}, false, 0, ""},
		{"temiz zincir", "10.0.0.1", "www.shop.example", []string{"edge.cdn.example"}, false, 0, ""},
		{"beyaz listedeki sorgu", "10.0.0.1", "allowed.example.org", []string{"x.tracker.example"}, false, 0, ""},
		{"beyaz listedeki hedef", "10.0.0.1", "a.shop.example", []string{"ok.tracker.example"}, false, 0, ""},
		{"muaf hedef", "10.0.0.1", "a.shop.example", []string{"web.corp.local"}, false, 0, ""},
		{"CNAME'siz cevap", "10.0.0.1", "plain.example", nil, false, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newFilter(t, cnameConfig)
			a.Next = cnameUpstream(c.chain...)
			req := new(dns.Msg)
			req.SetQuestion(dns.Fqdn(c.q), dns.TypeA)
			req.SetEdns0(1232, false)
			rec := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: c.client})
			rc, err := a.ServeDNS(context.Background(), rec, req)
			if err != nil {
				t.Fatal(err)
			}
			m := rec.Msg
			if !c.blocked {
				if rc != dns.RcodeSuccess || len(m.Answer) != len(c.chain)+1 {
					t.Fatalf("upstream cevabı değişmeden geçmeli: %v", m)
				}
				return
			}
			if rc != c.rcode || m.Rcode != c.rcode {
				t.Fatalf("rcode %d/%d want %d", rc, m.Rcode, c.rcode)
			}
			for _, rr := range m.Answer {
				if rr.Header().Rrtype == dns.TypeCNAME {
					t.Fatalf("engelleme cevabında CNAME zinciri olmamalı: %v", m.Answer)
				}
			}
			if c.answer != "" && (len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != c.answer ||
				m.Answer[0].Header().Name != dns.Fqdn(c.q)) {
				t.Fatalf("block page cevabı sorgu adına olmalı: %v", m.Answer)
			}
			var ede *dns.EDNS0_EDE
			for _, o := range m.IsEdns0().Option {
				if e, ok := o.(*dns.EDNS0_EDE); ok {
					ede = e
				}
			}
			if ede == nil || !strings.Contains(ede.ExtraText, "cname x.tracker.example") {
				t.Fatalf("EDE tetikleyen CNAME'i göstermeli: %v", ede)
			}
		})
	}
}

func TestCnameTargets(t *testing.T) {
	cn := func(o, tgt string) dns.RR {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: o, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: tgt}
	}
	m := new(dns.Msg)
	// sırasız ve büyük harfli zincir + zincire bağlı olmayan bir kayıt
	m.Answer = []dns.RR{
		cn("B.example.", "C.example."),
		cn("q.example.", "b.example."),
		cn("stray.example.", "z.example."),
		cn("c.example.", "d.example."),
	}
	got := cnameTargets(m, "Q.example.")
	want := []string{"b.example", "c.example", "d.example", "z.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// döngü sonsuza gitmemeli
	m.Answer = []dns.RR{cn("a.", "b."), cn("b.", "a.")}
	if got := cnameTargets(m, "a."); !slices.Equal(got, []string{"b", "a"}) {
		t.Fatalf("döngü: %v", got)
	}
	if cnameTargets(new(dns.Msg), "a.") != nil {
		t.Fatal("boş cevap")
	}
}

func BenchmarkServeDNSCNAME(b *testing.B) {
	a := newFilter(b, cnameConfig)
	a.Next = cnameUpstream("edge.cdn.example", "e1.akamai.example")
	req := new(dns.Msg)
	req.SetQuestion("www.shop.example.", dns.TypeA)
	w := &test.ResponseWriter{RemoteIP: "10.0.0.1"}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		a.ServeDNS(context.Background(), w, req)
	}
}
