package adfilter

import (
	"context"
	"net"
	"testing"

	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"
)

const safeConfig = `
default_policy: 1
categories:
  - {name: video, domains: [youtube.com]}
policies:
  - {id: 1, name: korumalı, safesearch: true}
  - {id: 2, name: serbest}
  - {id: 3, name: video-engelli, safesearch: true, blocked_categories: [video]}
  - {id: 4, name: beyaz, safesearch: true, whitelist: [google.com.tr]}
rules:
  - {id: 2, type: ip, selector: 10.0.0.2, policy: 2}
  - {id: 3, type: ip, selector: 10.0.0.3, policy: 3}
  - {id: 4, type: ip, selector: 10.0.0.4, policy: 4}
`

// safeUpstream SafeSearch hedeflerine sabit adres döner; diğer adları kaydeder.
func safeUpstream(seen *[]string) plugin.Handler {
	addrs := map[string]string{
		"forcesafesearch.google.com.":   "216.239.38.120",
		"restrictmoderate.youtube.com.": "216.239.38.119",
		"strict.bing.com.":              "204.79.197.220",
		"safe.duckduckgo.com.":          "52.142.124.215",
	}
	return plugin.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		q := r.Question[0]
		*seen = append(*seen, q.Name)
		m := new(dns.Msg)
		m.SetReply(r)
		if a, ok := addrs[q.Name]; ok && q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A: net.ParseIP(a)}}
		} else if !ok {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A: net.ParseIP("192.0.2.1")}}
		}
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})
}

func TestSafeSearch(t *testing.T) {
	var seen []string
	a := newFilter(t, safeConfig)
	a.Next = safeUpstream(&seen)
	collect := withLog(t, a)

	cases := []struct {
		client, q string
		target    string // "" => SafeSearch uygulanmaz
		addr      string
	}{
		{"10.0.0.1", "www.google.com.tr", "forcesafesearch.google.com.", "216.239.38.120"},
		{"10.0.0.1", "google.de", "forcesafesearch.google.com.", "216.239.38.120"},
		{"10.0.0.1", "www.youtube.com", "restrictmoderate.youtube.com.", "216.239.38.119"},
		{"10.0.0.1", "youtubei.googleapis.com", "restrictmoderate.youtube.com.", "216.239.38.119"},
		{"10.0.0.1", "www.bing.com", "strict.bing.com.", "204.79.197.220"},
		{"10.0.0.1", "duckduckgo.com", "safe.duckduckgo.com.", "52.142.124.215"},
		{"10.0.0.1", "mail.google.com", "", "192.0.2.1"},                                   // arama değil
		{"10.0.0.2", "www.google.com", "", "192.0.2.1"},                                    // politika kapalı
		{"10.0.0.4", "www.google.com.tr", "forcesafesearch.google.com.", "216.239.38.120"}, // beyaz listede de zorlanır
	}
	for _, c := range cases {
		seen = nil
		rc, m := query(t, a, c.client, c.q, dns.TypeA, true)
		if rc != dns.RcodeSuccess || m == nil {
			t.Fatalf("%s: rc %d", c.q, rc)
		}
		if c.target == "" {
			if len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != dns.TypeA || seen[0] != dns.Fqdn(c.q) {
				t.Errorf("%s (%s): SafeSearch uygulanmamalı: %v", c.q, c.client, m.Answer)
			}
			continue
		}
		if len(m.Answer) != 2 {
			t.Fatalf("%s: cevap %v", c.q, m.Answer)
		}
		cn, ok := m.Answer[0].(*dns.CNAME)
		if !ok || cn.Hdr.Name != dns.Fqdn(c.q) || cn.Target != c.target {
			t.Errorf("%s: CNAME %v", c.q, m.Answer[0])
		}
		if ar, ok := m.Answer[1].(*dns.A); !ok || ar.A.String() != c.addr || ar.Hdr.Name != c.target {
			t.Errorf("%s: A %v", c.q, m.Answer[1])
		}
		if len(seen) != 1 || seen[0] != c.target {
			t.Errorf("%s: upstream'e hedef sorulmalı: %v", c.q, seen)
		}
	}
	// Engelli kategori SafeSearch'ten önce gelir.
	if rc, _ := query(t, a, "10.0.0.3", "www.youtube.com", dns.TypeA, false); rc != dns.RcodeNameError {
		t.Errorf("engelli kategori: rc %d", rc)
	}
	// AAAA: hedefte kayıt yoksa CNAME + boş cevap (NODATA).
	_, m := query(t, a, "10.0.0.1", "www.bing.com", dns.TypeAAAA, false)
	if len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != dns.TypeCNAME || m.Rcode != dns.RcodeSuccess {
		t.Errorf("AAAA: %v", m)
	}

	rows := collect()
	checkRow(t, rows, "www.google.com.tr/A", map[string]any{"action": "allow", "match_kind": "safesearch",
		"matched": "forcesafesearch.google.com", "rcode": "NOERROR"})
}
