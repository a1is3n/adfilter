// Package adfilter, AD kullanıcı/grup ve IP/subnet bazlı politika uygulayan
// CoreDNS plugin'idir. Karar mantığı internal/engine'dedir; bu paket yalnızca
// DNS mesajlarını okur ve engelleme cevaplarını üretir.
package adfilter

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/querylog"
)

var errNoSnapshot = errors.New("adfilter: politika durumu yüklenmedi")

// AdFilter CoreDNS plugin.Handler uygulamasıdır.
type AdFilter struct {
	Next  plugin.Handler
	Store *engine.Store
	Now   func() time.Time
	// Log nil değilse sorgular ClickHouse'a loglanır. Muaf domainler yalnızca
	// log_exempt ayarı açıksa loglanır.
	Log *querylog.Logger
}

// Name plugin.Handler arayüzü içindir.
func (a *AdFilter) Name() string { return pluginName }

// ServeDNS plugin.Handler arayüzü içindir.
func (a *AdFilter) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	snap := a.Store.Load()
	if snap == nil {
		// Başlatma ilk yüklemeyi garanti ettiği için olmamalı; filtresiz cevap vermek
		// yerine güvenli tarafta kalınır.
		return dns.RcodeServerFailure, errNoSnapshot
	}
	state := request.Request{W: w, Req: r}
	qname, ok := domain.Normalize(state.Name())
	if !ok { // kök (".") veya geçersiz ad: filtrelenecek bir şey yok
		return plugin.NextOrFailure(a.Name(), a.Next, ctx, w, r)
	}
	ip, err := netip.ParseAddr(state.IP())
	if err != nil {
		return dns.RcodeServerFailure, err
	}
	start := time.Now()
	ip = ip.Unmap()
	res := snap.Decide(ip, qname, a.Now())
	logIt := a.Log != nil && (!res.Exempt || snap.LogExempt)
	if res.Blocked() {
		m := blockReply(state, snap, &res)
		if err := w.WriteMsg(m); err != nil {
			return dns.RcodeServerFailure, err
		}
		if logIt {
			a.logQuery(start, w, snap, ip, qname, state.QType(), &res, m.Rcode)
		}
		return m.Rcode, nil
	}
	if res.Verdict.Kind == filter.MatchSafeSearch {
		rc, err := a.safeSearch(ctx, w, r, state, res.Verdict.Matched)
		if logIt {
			a.logQuery(start, w, snap, ip, qname, state.QType(), &res, rc)
		}
		return rc, err
	}
	if res.Exempt || res.Forwarded != nil || res.Verdict.Kind == filter.MatchWhitelist {
		if !logIt {
			return plugin.NextOrFailure(a.Name(), a.Next, ctx, w, r)
		}
		rw := &rcodeWriter{ResponseWriter: w}
		rc, err := plugin.NextOrFailure(a.Name(), a.Next, ctx, rw, r)
		a.logQuery(start, w, snap, ip, qname, state.QType(), &res, rw.result(rc))
		return rc, err
	}

	// İzin verildi: upstream (veya cache) cevabındaki CNAME zincirini de denetle.
	cw := &cnameWriter{rcodeWriter: rcodeWriter{ResponseWriter: w}, state: state, snap: snap, res: &res}
	rc, err := plugin.NextOrFailure(a.Name(), a.Next, ctx, cw, r)
	if logIt {
		a.logQuery(start, w, snap, ip, qname, state.QType(), &res, cw.result(rc))
	}
	if cw.blocked {
		return cw.rcode, nil
	}
	return rc, err
}

// safeSearch cevabı: sorgu adı SafeSearch hedefine CNAME'lenir ve hedefin
// aynı tipteki kayıtları sonraki plugin'lerden (cache, forward) alınıp eklenir.
// Böylece istemci tek cevapta hem CNAME'i hem adresleri görür.
func (a *AdFilter) safeSearch(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, state request.Request, target string) (int, error) {
	sub := r.Copy()
	sub.Question[0].Name = dns.Fqdn(target)
	cw := &captureWriter{ResponseWriter: w}
	rc, err := plugin.NextOrFailure(a.Name(), a.Next, ctx, cw, sub)
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: state.QName(), Rrtype: dns.TypeCNAME, Class: dns.ClassINET,
		Ttl: safeSearchTTL}, Target: dns.Fqdn(target)}}
	switch {
	case cw.msg != nil:
		m.Rcode = cw.msg.Rcode
		if state.QType() != dns.TypeCNAME {
			m.Answer = append(m.Answer, cw.msg.Answer...)
		}
		m.Ns = cw.msg.Ns
	case err != nil || !plugin.ClientWrite(rc):
		m.Rcode = rc
		if m.Rcode == dns.RcodeSuccess {
			m.Rcode = dns.RcodeServerFailure
		}
	}
	state.SizeAndDo(m)
	if werr := w.WriteMsg(m); werr != nil {
		return dns.RcodeServerFailure, werr
	}
	return m.Rcode, nil
}

// safeSearchTTL SafeSearch CNAME'inin süresidir.
const safeSearchTTL = 300

// captureWriter alt sorgunun cevabını istemciye yazmadan yakalar.
type captureWriter struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (c *captureWriter) WriteMsg(m *dns.Msg) error { c.msg = m; return nil }

func (c *captureWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	c.msg = m
	return len(b), nil
}

// logQuery kararı log kaydına çevirip kuyruğa ekler (bloklamaz). Cevap
// yazıldıktan sonra çağrılır; buradaki iş (kategori araması dahil) istemcinin
// cevap gecikmesine eklenmez.
func (a *AdFilter) logQuery(start time.Time, w dns.ResponseWriter, snap *engine.Snapshot, ip netip.Addr, qname string, qtype uint16, res *engine.Result, rcode int) {
	e := querylog.Entry{
		TS: a.Now(), ClientIP: ip, QName: qname, QType: typeString(qtype), Blocked: res.Blocked(),
		RCode: rcodeString(rcode), Latency: time.Since(start),
		Categories: snap.Categories.LookupSet(qname), CategoryNames: snap.Categories.Names(),
	}
	e.SrcPort, e.Proto = remotePort(w)
	switch {
	case res.Exempt:
		e.Reason, e.MatchKind, e.Matched = "exempt", "exempt", res.Matched
	case res.Forwarded != nil:
		e.Reason, e.MatchKind, e.Matched, e.Upstream = "forwarded", string(filter.MatchForwarded), res.Matched, strings.Join(res.Forwarded, ",")
	default:
		d := &res.Decision
		e.Username, e.Group, e.Reason, e.RuleID, e.PolicyID = d.Username, d.Group, string(d.Code), d.RuleID, d.PolicyID
		e.Selector = d.Selector
		e.MatchKind, e.Matched, e.Category, e.CNAME = string(res.Verdict.Kind), res.Verdict.Matched, res.Verdict.Category, res.CNAME
		if le := res.Verdict.Entry; le != nil {
			e.ListEntry = le.ID
		}
	}
	a.Log.Log(e)
}

// remotePort istemcinin kaynak portunu ve taşıma protokolünü döner.
func remotePort(w dns.ResponseWriter) (uint16, string) {
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		return uint16(a.Port), "udp"
	case *net.TCPAddr:
		return uint16(a.Port), "tcp"
	}
	return 0, ""
}

func typeString(t uint16) string {
	if s, ok := dns.TypeToString[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

func rcodeString(rc int) string {
	if s, ok := dns.RcodeToString[rc]; ok {
		return s
	}
	return "RCODE" + strconv.Itoa(rc)
}

// rcodeWriter istemciye yazılan cevabın rcode'unu kaydeder.
type rcodeWriter struct {
	dns.ResponseWriter
	rcode int
	wrote bool
}

func (rw *rcodeWriter) WriteMsg(m *dns.Msg) error {
	rw.rcode, rw.wrote = m.Rcode, true
	return rw.ResponseWriter.WriteMsg(m)
}

func (rw *rcodeWriter) Write(b []byte) (int, error) {
	if len(b) >= 4 {
		rw.rcode, rw.wrote = int(b[3]&0x0f), true
	}
	return rw.ResponseWriter.Write(b)
}

// result yazılan cevabın rcode'unu, cevap yazılmadıysa (CoreDNS hata cevabını
// kendisi yazar) plugin zincirinin döndürdüğü kodu verir.
func (rw *rcodeWriter) result(rc int) int {
	if rw.wrote {
		return rw.rcode
	}
	return rc
}

// cnameWriter, sonraki plugin'lerin (cache/forward) yazdığı cevabı yakalar ve
// CNAME hedeflerinden biri istemcinin politikasına göre engelliyse cevabı
// engelleme cevabıyla değiştirir. adfilter cache'ten önce çalıştığı için cache'ten
// dönen cevaplar da buradan geçer.
type cnameWriter struct {
	rcodeWriter
	state   request.Request
	snap    *engine.Snapshot
	res     *engine.Result
	blocked bool
}

func (cw *cnameWriter) WriteMsg(m *dns.Msg) error {
	if names := cnameTargets(m, cw.state.Name()); len(names) > 0 && cw.snap.CheckCNAMEs(cw.res, names) {
		br := blockReply(cw.state, cw.snap, cw.res)
		cw.blocked = true
		return cw.rcodeWriter.WriteMsg(br)
	}
	return cw.rcodeWriter.WriteMsg(m)
}

func (cw *cnameWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return cw.rcodeWriter.Write(b)
	}
	if err := cw.WriteMsg(m); err != nil {
		return 0, err
	}
	return len(b), nil
}

// cnameTargets cevaptaki CNAME hedeflerini normalleştirilmiş olarak döner:
// önce qname'den başlayan zincir sırasıyla, ardından zincire bağlanmayan
// diğer hedefler (eksik veya sırasız cevaplara karşı).
func cnameTargets(m *dns.Msg, qname string) []string {
	var owners, targets []string
	for _, rr := range m.Answer {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		o, ok1 := domain.Normalize(c.Hdr.Name)
		t, ok2 := domain.Normalize(c.Target)
		if ok1 && ok2 {
			owners, targets = append(owners, o), append(targets, t)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	out := make([]string, 0, len(targets))
	used := make([]bool, len(targets))
	cur, _ := domain.Normalize(qname)
	for step := 0; step < len(targets); step++ {
		i := slices.Index(owners, cur)
		if i < 0 || used[i] {
			break
		}
		used[i] = true
		out = append(out, targets[i])
		cur = targets[i]
	}
	for i, t := range targets {
		if !used[i] && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// blockReply engelleme cevabını üretir:
//   - nxdomain: NXDOMAIN + negatif cache için SOA
//   - zero_ip: A için 0.0.0.0, AAAA için ::, diğer tipler için NODATA
//   - block_page: A/AAAA için block page adresi (tanımlı değilse NODATA)
//
// İstemci EDNS kullanıyorsa RFC 8914 "Filtered" genişletilmiş hata kodu eklenir.
func blockReply(state request.Request, snap *engine.Snapshot, res *engine.Result) *dns.Msg {
	v := &res.Verdict
	m := new(dns.Msg)
	m.SetReply(state.Req)
	m.RecursionAvailable = true
	ttl := snap.BlockTTL
	qname := state.QName()

	var addr netip.Addr
	switch v.Response {
	case filter.RespZeroIP:
		if state.QType() == dns.TypeA {
			addr = netip.IPv4Unspecified()
		} else if state.QType() == dns.TypeAAAA {
			addr = netip.IPv6Unspecified()
		}
	case filter.RespBlockPage:
		if state.QType() == dns.TypeA {
			addr = snap.BlockPageIPv4
		} else if state.QType() == dns.TypeAAAA {
			addr = snap.BlockPageIPv6
		}
	default:
		m.Rcode = dns.RcodeNameError
	}

	hdr := dns.RR_Header{Name: qname, Class: dns.ClassINET, Ttl: ttl}
	switch {
	case addr.Is4():
		hdr.Rrtype = dns.TypeA
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IP(addr.AsSlice())}}
	case addr.Is6():
		hdr.Rrtype = dns.TypeAAAA
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IP(addr.AsSlice())}}
	default: // NXDOMAIN veya NODATA: negatif cache süresi için SOA
		m.Ns = []dns.RR{blockSOA(qname, ttl)}
	}

	if state.Req.IsEdns0() != nil {
		state.SizeAndDo(m)
		if opt := m.IsEdns0(); opt != nil {
			text := "adfilter: " + v.Category
			if res.CNAME != "" {
				text += " (cname " + res.CNAME + ")"
			}
			opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeFiltered, ExtraText: text})
		}
	}
	return m
}

func blockSOA(zone string, ttl uint32) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      "adfilter.invalid.",
		Mbox:    "hostmaster.adfilter.invalid.",
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  ttl,
	}
}
