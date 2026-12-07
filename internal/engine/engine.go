// Package engine, bir DNS düğümünün bellekteki politika durumunu (snapshot) ve
// bir sorgu için tam kararı (muafiyet → politika çözümleme → filtre) içerir.
// DNS plugin'i ve API'deki simülasyon ekranı aynı Decide fonksiyonunu kullanır.
package engine

import (
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
)

// Snapshot, belirli bir andaki tüm politika durumudur. Oluşturulduktan sonra
// değiştirilmez; güncelleme yeni bir Snapshot'ın atomik olarak yerleştirilmesiyle yapılır.
type Snapshot struct {
	Version  uint64
	LoadedAt time.Time

	Rules      *policy.RuleSet
	Policies   map[uint32]*filter.Compiled
	Categories *domain.Index
	Exempt     *domain.Set
	Sessions   map[netip.Addr]*policy.Session // anahtarlar unmap edilmiş

	BlockPageIPv4 netip.Addr // geçersizse block_page cevabı A için NODATA olur
	BlockPageIPv6 netip.Addr
	BlockTTL      uint32
	LogExempt     bool

	// Forwarders koşullu yönlendirmelerdir (domain -> "ip:port" sunucuları);
	// bu domainler filtrelenmez. Upstreams dış DNS sunucularıdır; boşsa
	// düğümün Corefile'ındaki forward kullanılır.
	Forwarders map[string][]string
	Upstreams  []string
}

// Forward qname'i (veya en yakın üst domainini) kapsayan koşullu yönlendirmeyi
// döner. En uzun eşleşme kazanır.
func (s *Snapshot) Forward(qname string) (dom string, servers []string, ok bool) {
	if len(s.Forwarders) == 0 {
		return "", nil, false
	}
	for n := qname; ; {
		if srv, ok := s.Forwarders[n]; ok {
			return n, srv, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return "", nil, false
		}
		n = n[i+1:]
	}
}

// Session ip'deki oturumu döner (yoksa nil).
func (s *Snapshot) Session(ip netip.Addr) *policy.Session {
	return s.Sessions[ip.Unmap()]
}

// Result, bir sorgu için tam karardır.
type Result struct {
	Exempt  bool   // muaf domain: filtre uygulanmadı
	Matched string // muafsa eşleşen muaf domain, yönlendirildiyse yönlendirme domaini
	// Forwarded, koşullu yönlendirmenin sunucularıdır (filtre uygulanmadı).
	Forwarded []string
	Decision  policy.Decision
	Policy    *filter.Compiled // muafsa nil
	Verdict   filter.Verdict

	// CNAME, engel upstream cevabındaki bir CNAME hedefinden geldiyse o isimdir
	// (CNAME gizleme). Boşsa karar sorgu adının kendisine göre verilmiştir.
	CNAME string
}

// Blocked sorgunun engellenip engellenmediğini döner.
func (r Result) Blocked() bool { return r.Verdict.Action == filter.Block }

// Explanation, "neden engellendi/izin verildi" için Türkçe açıklama üretir.
func (r Result) Explanation() string {
	if r.Exempt {
		return fmt.Sprintf("Muaf domain (%s); filtre uygulanmadı", r.Matched)
	}
	if r.Forwarded != nil {
		return fmt.Sprintf("Koşullu yönlendirme: %s → %s; filtre uygulanmadı", r.Matched, strings.Join(r.Forwarded, ", "))
	}
	var b strings.Builder
	b.WriteString(r.Decision.Reason)
	if r.Policy != nil {
		fmt.Fprintf(&b, " → politika %d (%s)", r.Policy.ID, r.Policy.Name)
	}
	v := r.Verdict
	switch v.Kind {
	case filter.MatchCanary:
		b.WriteString("; DoH canary domaini, her zaman NXDOMAIN")
	case filter.MatchWhitelist:
		fmt.Fprintf(&b, "; %s (%s)", listText("beyaz liste", v.Entry), v.Matched)
	case filter.MatchBlacklist:
		fmt.Fprintf(&b, "; %s (%s)", listText("kara liste", v.Entry), v.Matched)
	case filter.MatchCategory:
		fmt.Fprintf(&b, "; %s kategorisinde (%s)", v.Category, v.Matched)
	case filter.MatchSafeSearch:
		fmt.Fprintf(&b, "; SafeSearch zorlanıyor (%s)", v.Matched)
	case filter.MatchNotAllowlisted:
		b.WriteString("; beyaz listede yok (politika yalnızca beyaz liste modunda)")
	}
	if r.CNAME != "" {
		fmt.Fprintf(&b, "; upstream cevabındaki CNAME %s üzerinden", r.CNAME)
	}
	return b.String()
}

// listText kararı veren listeyi anlatır: "merkezi beyaz liste #12 (Pilot,
// Kisitli)"; kimliksiz (statik YAML) girdide yalnızca liste adı.
func listText(name string, e *filter.ListEntry) string {
	switch {
	case e == nil:
		return name + "de"
	case e.Scope == "":
		return fmt.Sprintf("merkezi %s #%d", name, e.ID)
	}
	return fmt.Sprintf("merkezi %s #%d (%s)", name, e.ID, e.Scope)
}

// CheckCNAMEs, izin verilmiş bir sorgunun upstream cevabındaki CNAME
// hedeflerini aynı politikayla kontrol eder (CNAME gizleme). Zincirde engelli
// bir isim varsa r engellenmiş olarak güncellenir ve true döner.
//
// Muaf hedefler atlanır. Sorgu adı beyaz listedeyse kontrol yapılmaz: yönetici
// domaine açıkça izin vermiştir ve CDN zincirleri çoğu zaman engelli kategorilere
// düşer. Hedef beyaz listedeyse Evaluate zaten izin verir.
func (s *Snapshot) CheckCNAMEs(r *Result, names []string) bool {
	if r.Exempt || r.Forwarded != nil || r.Policy == nil || r.Blocked() || r.Verdict.Kind == filter.MatchWhitelist {
		return false
	}
	for _, n := range names {
		if _, ok := s.Exempt.Match(n); ok {
			continue
		}
		if v := r.Policy.Evaluate(n); v.Action == filter.Block {
			r.Verdict = v
			r.CNAME = n
			return true
		}
	}
	return false
}

// Decide, ip'den gelen normalleştirilmiş qname için kararı verir.
func (s *Snapshot) Decide(ip netip.Addr, qname string, now time.Time) Result {
	return s.DecideWithSession(ip, s.Session(ip), qname, now)
}

// DecideWithSession, oturumu çağıranın verdiği karar fonksiyonudur
// (simülasyonda "bu IP'de şu kullanıcı olsaydı" sorusu için).
func (s *Snapshot) DecideWithSession(ip netip.Addr, sess *policy.Session, qname string, now time.Time) Result {
	if d, srv, ok := s.Forward(qname); ok {
		return Result{Matched: d, Forwarded: srv, Verdict: filter.Verdict{Action: filter.Allow, Kind: filter.MatchForwarded, Matched: d}}
	}
	if m, ok := s.Exempt.Match(qname); ok {
		return Result{Exempt: true, Matched: m, Verdict: filter.Verdict{Action: filter.Allow}}
	}
	d := policy.Resolve(ip, sess, s.Rules, now)
	p := s.Policies[d.PolicyID]
	if p == nil {
		// Doğrulanmış bir snapshot'ta olmamalı; güvenli tarafta kalıp varsayılana düş.
		p = s.Policies[s.Rules.DefaultPolicyID()]
	}
	r := Result{Decision: d, Policy: p}
	if p != nil {
		r.Verdict = p.Evaluate(qname)
	} else {
		r.Verdict = filter.Verdict{Action: filter.Allow}
	}
	return r
}

// Store, güncel Snapshot'ı tutar. Okumalar kilitsizdir.
type Store struct {
	cur atomic.Pointer[Snapshot]
}

// Load güncel snapshot'ı döner; henüz yüklenmediyse nil.
func (st *Store) Load() *Snapshot { return st.cur.Load() }

// Swap yeni snapshot'ı atomik olarak yerleştirir.
func (st *Store) Swap(s *Snapshot) { st.cur.Store(s) }
