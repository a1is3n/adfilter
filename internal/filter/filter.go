// Package filter, bir politikanın bir sorgu adına uygulanmasını (izin/engel
// kararı) içerir. CoreDNS'ten bağımsızdır; API simülasyonu da kullanır.
package filter

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/a1is3n/adfilter/internal/domain"
)

// BlockResponse engellenen sorgulara verilecek cevabın tipidir.
type BlockResponse string

const (
	RespNXDomain  BlockResponse = "nxdomain"
	RespZeroIP    BlockResponse = "zero_ip"    // A: 0.0.0.0, AAAA: ::
	RespBlockPage BlockResponse = "block_page" // block page IP'si
)

// Valid cevap tipinin tanınıp tanınmadığını döner.
func (r BlockResponse) Valid() bool {
	switch r {
	case RespNXDomain, RespZeroIP, RespBlockPage:
		return true
	}
	return false
}

// CanaryDomain, Firefox'un DoH'yi otomatik açmadan önce sorguladığı domaindir.
// NXDOMAIN cevabı Firefox'a ağın DoH'yi devre dışı bırakmasını istediğini bildirir.
const CanaryDomain = "use-application-dns.net"

// Policy bir filtreleme politikasının tanımıdır.
type Policy struct {
	ID                uint32
	Name              string
	BlockedCategories []string
	Whitelist         []string
	Blacklist         []string
	SafeSearch        bool // arama motorlarında SafeSearch zorlaması (safesearch.go)
	// AllowlistOnly: yalnızca beyaz liste (varsayılan engel). Beyaz listede
	// olmayan her ad BlockResponse ile engellenir; kara liste ve kategoriler
	// anlamsızlaşır. Muaf domainler (iç domain, filtre FQDN'i) etkilenmez.
	AllowlistOnly bool
	BlockResponse BlockResponse
	// Entries merkezi listenin bu politikaya uygulanan girdileridir
	// (Whitelist/Blacklist'e ek olarak; statik YAML yalnızca onları kullanır).
	Entries []ListEntry
}

// ListEntry merkezi beyaz/kara listenin bir politikaya uygulanan girdisidir.
type ListEntry struct {
	ID     uint32
	Allow  bool // true: beyaz liste, false: kara liste
	Domain string
	// Width kapsam genişliğidir. Bir ada hem beyaz hem kara girdi uyarsa önce
	// daha belirli (uzun) ad kazanır; adlar aynıysa genişliği küçük (daha dar
	// kapsamlı) olan, o da eşitse kara girdi kazanır (bkz. Evaluate).
	// Politikaya özel girdiler (ve Whitelist/Blacklist) 1'dir.
	Width uint32
	// Scope kapsamın açıklamasıdır ("tüm politikalar", "Pilot, Kisitli");
	// yalnızca API tarafında (simülasyon) doludur.
	Scope string
}

// Kapsam genişlikleri: dinamik kapsamlar her politika listesinden geniştir.
const (
	WidthAll                    uint32 = 1 << 31
	WidthAllExceptAllowlistOnly uint32 = 1<<31 - 1
)

// Compiled, bir Index'e karşı derlenmiş, salt okunur politikadır.
type Compiled struct {
	Policy
	blocked   domain.CategorySet
	whitelist *domain.Set
	blacklist *domain.Set
	allowMeta map[string]*ListEntry // eşleşen domain -> en dar kapsamlı girdi
	blockMeta map[string]*ListEntry
	index     *domain.Index
	catResp   map[string]BlockResponse // kategori bazında cevap (politikadakini ezer)
}

// Compile politikayı doğrular ve derler. catResp kategori bazında engelleme
// cevaplarıdır (nil olabilir); bir kategoride tanımlıysa politikadaki tipi ezer.
func Compile(p Policy, idx *domain.Index, catResp map[string]BlockResponse) (*Compiled, error) {
	var errs []error
	if p.BlockResponse == "" {
		p.BlockResponse = RespNXDomain
	}
	if !p.BlockResponse.Valid() {
		errs = append(errs, fmt.Errorf("geçersiz engelleme cevabı %q", p.BlockResponse))
	}
	c := &Compiled{Policy: p, index: idx, catResp: catResp}
	var unknown []string
	c.blocked, unknown = idx.Set(p.BlockedCategories)
	if len(unknown) > 0 {
		errs = append(errs, fmt.Errorf("bilinmeyen kategori: %s", strings.Join(unknown, ", ")))
	}
	allow, block := listDomains(p.Whitelist, p.Entries, true), listDomains(p.Blacklist, p.Entries, false)
	var err error
	if c.whitelist, err = domain.NewSet(slices.Collect(maps.Keys(allow))...); err != nil {
		errs = append(errs, fmt.Errorf("beyaz liste: %w", err))
	}
	if c.blacklist, err = domain.NewSet(slices.Collect(maps.Keys(block))...); err != nil {
		errs = append(errs, fmt.Errorf("kara liste: %w", err))
	}
	c.allowMeta, c.blockMeta = normalizedMeta(allow), normalizedMeta(block)
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("politika %d (%s): %w", p.ID, p.Name, err)
	}
	return c, nil
}

// listDomains düz liste ve girdilerden (allow tipindekiler) domain -> en dar
// kapsamlı girdi eşlemesini kurar. Aynı genişlikte küçük kimlik kazanır.
func listDomains(plain []string, entries []ListEntry, allow bool) map[string]ListEntry {
	out := map[string]ListEntry{}
	add := func(e ListEntry) {
		if cur, ok := out[e.Domain]; ok && (cur.Width < e.Width || (cur.Width == e.Width && cur.ID <= e.ID)) {
			return
		}
		out[e.Domain] = e
	}
	for _, d := range plain {
		add(ListEntry{Allow: allow, Domain: d, Width: 1})
	}
	for _, e := range entries {
		if e.Allow == allow {
			add(e)
		}
	}
	return out
}

// normalizedMeta eşlemenin anahtarlarını Set'in döndüreceği normalleştirilmiş
// biçime çevirir ("*.x" ve büyük harf gibi yazımlar için).
func normalizedMeta(in map[string]ListEntry) map[string]*ListEntry {
	out := make(map[string]*ListEntry, len(in))
	for d, e := range in {
		m, ok := domain.ParseListEntry(d)
		if !ok {
			continue
		}
		if cur, ok := out[m]; ok && (cur.Width < e.Width || (cur.Width == e.Width && cur.ID <= e.ID)) {
			continue
		}
		out[m] = &e
	}
	return out
}

// Action karar tipidir.
type Action uint8

const (
	Allow Action = iota + 1
	Block
)

func (a Action) String() string {
	if a == Block {
		return "block"
	}
	return "allow"
}

// MatchKind kararın hangi listeden geldiğini belirtir.
type MatchKind string

const (
	MatchNone      MatchKind = ""
	MatchCanary    MatchKind = "canary"
	MatchWhitelist MatchKind = "whitelist"
	MatchBlacklist MatchKind = "blacklist"
	MatchCategory  MatchKind = "category"
	// MatchSafeSearch: izin verildi, ama ad SafeSearch hedefine (Matched)
	// CNAME ile yönlendirilir.
	MatchSafeSearch MatchKind = "safesearch"
	// MatchNotAllowlisted: politika yalnızca beyaz liste modunda ve ad beyaz
	// listede yok.
	MatchNotAllowlisted MatchKind = "not_allowlisted"
	// MatchForwarded: ad koşullu yönlendirmeyle belirtilen sunucuya gider;
	// filtre uygulanmaz (engine.Snapshot.Forward).
	MatchForwarded MatchKind = "forwarded"
)

// Kategori olarak loglanan özel değerler.
const (
	CategoryCustomBlacklist = "custom-blacklist"
	CategoryCanary          = "doh-canary"
	CategoryNotAllowlisted  = "not-allowlisted"
)

// Verdict bir sorgu için filtre kararıdır.
type Verdict struct {
	Action   Action
	Kind     MatchKind
	Category string        // engellendiyse kategori
	Matched  string        // eşleşen liste girdisi (domain veya üst domaini)
	Response BlockResponse // engellendiyse verilecek cevap tipi
	// Entry kararı veren merkezi liste girdisidir (beyaz/kara liste
	// eşleşmesinde; statik YAML listelerinde ID 0).
	Entry *ListEntry
}

// Evaluate normalleştirilmiş qname için kararı verir.
// Sıra: DoH canary > beyaz liste > (yalnızca beyaz liste modunda: engel) >
// kara liste > engelli kategoriler > SafeSearch. Beyaz liste kara listeyi ve
// kategorileri ezer; SafeSearch zorlaması beyaz listedeki arama motorlarına da
// uygulanır. Tek istisna çakışmadır: ada hem beyaz hem kara girdi uyuyorsa
// kazananı blackWins seçer ve kara kazanırsa ad kara listeden engellenir.
func (c *Compiled) Evaluate(qname string) Verdict {
	if qname == CanaryDomain || strings.HasSuffix(qname, "."+CanaryDomain) {
		return Verdict{Action: Block, Kind: MatchCanary, Category: CategoryCanary,
			Matched: CanaryDomain, Response: RespNXDomain}
	}
	wm, wok := c.whitelist.Match(qname)
	bm, bok := c.blacklist.Match(qname)
	blackWins := wok && bok && c.blackWins(wm, bm)
	if wok && !blackWins {
		if v, ok := c.safeSearch(qname); ok {
			return v
		}
		return Verdict{Action: Allow, Kind: MatchWhitelist, Matched: wm, Entry: entryRef(c.allowMeta, wm)}
	}
	if blackWins || (bok && !c.AllowlistOnly) {
		return Verdict{Action: Block, Kind: MatchBlacklist, Category: CategoryCustomBlacklist,
			Matched: bm, Response: c.BlockResponse, Entry: entryRef(c.blockMeta, bm)}
	}
	if c.AllowlistOnly {
		return Verdict{Action: Block, Kind: MatchNotAllowlisted, Category: CategoryNotAllowlisted,
			Response: c.BlockResponse}
	}
	if m, cat, ok := c.index.Match(qname, &c.blocked); ok {
		resp := c.BlockResponse
		if r := c.catResp[cat]; r != "" {
			resp = r
		}
		return Verdict{Action: Block, Kind: MatchCategory, Category: cat, Matched: m, Response: resp}
	}
	if v, ok := c.safeSearch(qname); ok {
		return v
	}
	return Verdict{Action: Allow}
}

// blackWins, bir ada hem beyaz (wm) hem kara (bm) girdi uyduğunda kara
// girdinin kazanıp kazanmadığını söyler. Sırayla:
//  1. Daha belirli ad kazanır: wm ve bm her kümenin en belirli eşleşmesidir
//     (Set.Match) ve ikisi de qname'in sonekidir; farklıysa uzun olan (etiketi
//     fazla olan) ada daha yakındır. kurum.example beyaz + takip.kurum.example kara →
//     kara; ornek.com kara + destek.ornek.com beyaz → beyaz. Kapsam bu
//     adımda belirleyici değildir.
//  2. Ad aynıysa daha dar kapsam (küçük ListEntry.Width) kazanır.
//  3. Ad ve kapsam aynıysa kara kazanır.
func (c *Compiled) blackWins(wm, bm string) bool {
	if wm != bm {
		return len(bm) > len(wm)
	}
	return c.blockMeta[bm].Width <= c.allowMeta[wm].Width // Set ve meta aynı domainlerden kurulur
}

// entryRef eşleşen domainin girdisini döner (kimliksiz statik girdide nil).
// Dönen değer paylaşılır, değiştirilmemelidir.
func entryRef(meta map[string]*ListEntry, m string) *ListEntry {
	if e := meta[m]; e != nil && e.ID != 0 {
		return e
	}
	return nil
}

func (c *Compiled) safeSearch(qname string) (Verdict, bool) {
	if !c.SafeSearch {
		return Verdict{}, false
	}
	t, ok := SafeSearchTarget(qname)
	if !ok {
		return Verdict{}, false
	}
	return Verdict{Action: Allow, Kind: MatchSafeSearch, Matched: t}, true
}
