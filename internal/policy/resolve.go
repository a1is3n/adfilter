package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // saat dilimi verisi binary'ye gömülü; konteynerde tzdata gerekmez
)

// DefaultTimezone, zamanlamalı kuralların varsayılan saat dilimidir.
const DefaultTimezone = "Europe/Istanbul"

// Options, RuleSet derlenirken kullanılan genel ayarlardır.
type Options struct {
	DefaultPolicyID uint32
	// Location zamanlamalı kuralların değerlendirileceği saat dilimidir.
	// nil => DefaultTimezone.
	Location *time.Location
	// Shared çok kullanıcılı (RDS, ortak kullanılan) makinelerin adresleridir.
	// Bu adreslerde oturuma bakılmaz; yalnızca ip/subnet kuralları uygulanır.
	Shared []netip.Prefix
}

// RuleError, derleme sırasında atlanan geçersiz bir kuralı açıklar.
type RuleError struct {
	RuleID uint32
	Err    error
}

func (e RuleError) Error() string { return fmt.Sprintf("kural %d: %v", e.RuleID, e.Err) }

// entry indekslerdeki tek bir girdidir: bir kuralın bir seçicisi. sel,
// RuleSet.labels içindeki sıradır (seçicinin metni derlemede bir kez üretilir;
// sorgu yolunda bellek ayrılmaz).
type entry struct {
	rule *Rule
	sel  int32
}

type netRule struct {
	prefix netip.Prefix
	entry
}

// principalIndex kullanıcı veya grup seçicilerini SID'e ve ada göre indeksler.
// SID'li seçiciler yalnızca SID ile, SID'siz seçiciler yalnızca adla eşleşir.
type principalIndex struct {
	bySID  map[string][]entry // öncelik sırasında
	byName map[string][]entry
}

func newPrincipalIndex() principalIndex {
	return principalIndex{bySID: map[string][]entry{}, byName: map[string][]entry{}}
}

// best, sid veya ad ile eşleşen ve o an etkin olan en yüksek öncelikli girdiyi döner.
func (pi *principalIndex) best(sid, name string, norm func(string) string, now time.Time, loc *time.Location) entry {
	var a, b entry
	if sid != "" {
		a = firstActive(pi.bySID[NormalizeSID(sid)], now, loc)
	}
	if name != "" {
		b = firstActive(pi.byName[norm(name)], now, loc)
	}
	if a.rule == nil || (b.rule != nil && less(b.rule, a.rule)) {
		return b
	}
	return a
}

// RuleSet, Resolve için önceden derlenmiş, salt okunur kural kümesidir.
// Oluşturulduktan sonra değiştirilmez; eşzamanlı okumalar için güvenlidir.
type RuleSet struct {
	defaultPolicy uint32
	loc           *time.Location
	locked        []netRule // prefix uzunluğu azalan, sonra öncelik sırasında
	network       []netRule
	users         principalIndex
	groups        principalIndex
	shared        []netip.Prefix
	labels        []string // seçici metinleri (Selector.String), entry.sel sırasıyla
}

// Compile kuralları doğrular ve hızlı arama için derler. Geçersiz kurallar
// atlanır ve hata listesinde döner; geçerli kurallar yine de kullanılır, böylece
// tek bir bozuk kural tüm filtrelemeyi durdurmaz.
func Compile(rules []Rule, opts Options) (*RuleSet, []RuleError) {
	rs := &RuleSet{
		defaultPolicy: opts.DefaultPolicyID,
		loc:           opts.Location,
		users:         newPrincipalIndex(),
		groups:        newPrincipalIndex(),
	}
	for _, p := range opts.Shared {
		rs.shared = append(rs.shared, normPrefix(p))
	}
	if rs.loc == nil {
		loc, err := time.LoadLocation(DefaultTimezone)
		if err != nil { // tzdata gömülü olduğundan olmamalı
			panic(err)
		}
		rs.loc = loc
	}
	var errs []RuleError

	// Kurallar ve seçiciler tek tamponlara kopyalanır: çağıranın dilimi
	// sonradan değişse de RuleSet etkilenmez. Kapasite baştan ayrıldığından
	// işaretçiler geçerli kalır.
	nsel := 0
	for i := range rules {
		nsel += max(len(rules[i].Selectors), 1)
	}
	ruleBuf := make([]Rule, 0, len(rules))
	sels := make([]Selector, 0, nsel)
	for i := range rules {
		if !rules[i].Enabled {
			continue
		}
		if err := ValidateRule(&rules[i]); err != nil {
			errs = append(errs, RuleError{rules[i].ID, err})
			continue
		}
		ruleBuf = append(ruleBuf, rules[i])
		r := &ruleBuf[len(ruleBuf)-1]
		first := len(sels)
		if len(r.Selectors) > 0 {
			sels = append(sels, r.Selectors...)
		} else {
			sels = append(sels, Selector{Type: r.SelectorType, Value: r.Selector, SID: r.SID})
		}
		r.Selectors = sels[first:len(sels):len(sels)]
		if len(r.Schedules) > 0 {
			r.Schedules = append([]Schedule(nil), r.Schedules...)
		}
		// Her seçici indekslere ayrı girdi olarak açılır.
		for j := first; j < len(sels); j++ {
			e, sel := entry{rule: r, sel: int32(j)}, &sels[j]
			switch sel.Type {
			case SelectorUser:
				rs.users.add(e, sel, NormalizeUser)
			case SelectorGroup:
				rs.groups.add(e, sel, NormalizeGroup)
			case SelectorIP, SelectorSubnet:
				p, _ := ParseNetSelector(sel.Type, sel.Value) // ValidateRule doğruladı
				nr := netRule{prefix: p, entry: e}
				if r.Locked {
					rs.locked = append(rs.locked, nr)
				} else {
					rs.network = append(rs.network, nr)
				}
			}
		}
	}
	// Seçici metinleri tek bir dizginin parçalarıdır.
	var b strings.Builder
	ends := make([]int, len(sels))
	for i := range sels {
		b.WriteString(sels[i].String())
		ends[i] = b.Len()
	}
	all := b.String()
	rs.labels = make([]string, len(sels))
	start := 0
	for i, end := range ends {
		rs.labels[i] = all[start:end]
		start = end
	}

	sortNet(rs.locked)
	sortNet(rs.network)
	for _, pi := range []principalIndex{rs.users, rs.groups} {
		for _, l := range pi.bySID {
			sortEntries(l)
		}
		for _, l := range pi.byName {
			sortEntries(l)
		}
	}
	return rs, errs
}

func (pi *principalIndex) add(e entry, sel *Selector, norm func(string) string) {
	if sel.SID != "" {
		k := NormalizeSID(sel.SID)
		pi.bySID[k] = append(pi.bySID[k], e)
		return
	}
	k := norm(sel.Value)
	pi.byName[k] = append(pi.byName[k], e)
}

// ValidateRule tek bir kuralı doğrular. API yazma işlemlerinde de kullanılır.
func ValidateRule(r *Rule) error {
	if len(r.Schedules) > MaxSchedules {
		return fmt.Errorf("en fazla %d zaman aralığı olabilir (%d var)", MaxSchedules, len(r.Schedules))
	}
	for i := range r.Schedules {
		if err := r.Schedules[i].Validate(); err != nil {
			return fmt.Errorf("zaman aralığı %d: %w", i+1, err)
		}
	}
	if r.Schedule != nil {
		if err := r.Schedule.Validate(); err != nil {
			return err
		}
	}
	sels := r.Sels()
	if len(sels) > MaxSelectors {
		return fmt.Errorf("en fazla %d seçici olabilir (%d var)", MaxSelectors, len(sels))
	}
	hasNet := false
	for i := range sels {
		if err := validateSelector(&sels[i]); err != nil {
			if len(sels) > 1 {
				return fmt.Errorf("seçici %d: %w", i+1, err)
			}
			return err
		}
		hasNet = hasNet || sels[i].Type == SelectorIP || sels[i].Type == SelectorSubnet
	}
	// Kural içi tekrar (tek seçicide gereksiz; derleme her snapshot'ta çalışır).
	if len(sels) > 1 {
		seen := make(map[string]bool, len(sels))
		for _, s := range sels {
			k := SelectorKey(s)
			if seen[k] {
				return fmt.Errorf("seçici %s kuralda birden fazla kez geçiyor", s)
			}
			seen[k] = true
		}
	}
	if r.Locked && !hasNet {
		return fmt.Errorf("locked için kuralda en az bir ip/subnet seçicisi olmalı")
	}
	return nil
}

// validateSelector tek bir seçiciyi doğrular.
func validateSelector(s *Selector) error {
	switch s.Type {
	case SelectorUser, SelectorGroup:
		if s.SID != "" {
			if !ValidSID(s.SID) {
				return fmt.Errorf("geçersiz SID %q", s.SID)
			}
			return nil
		}
		if s.Type == SelectorUser && NormalizeUser(s.Value) == "" {
			return fmt.Errorf("boş kullanıcı adı")
		}
		if NormalizeGroup(s.Value) == "" {
			return fmt.Errorf("boş %s adı", s.Type)
		}
		return nil
	case SelectorIP, SelectorSubnet:
		if s.SID != "" {
			return fmt.Errorf("SID yalnızca kullanıcı/grup seçicilerinde kullanılabilir")
		}
		_, err := ParseNetSelector(s.Type, s.Value)
		return err
	default:
		return fmt.Errorf("bilinmeyen seçici tipi %q", s.Type)
	}
}

// SelectorKey seçicinin karşılaştırma anahtarıdır: aynı kişi, grup veya ağ
// aynı anahtarı verir (ip 10.0.0.1 ile subnet 10.0.0.1/32 aynıdır). Kural
// içi tekrar denetimi ve kurallar arası uyarı içindir; geçersiz seçicide boş.
func SelectorKey(s Selector) string {
	if validateSelector(&s) != nil {
		return ""
	}
	switch s.Type {
	case SelectorIP, SelectorSubnet:
		p, _ := ParseNetSelector(s.Type, s.Value)
		return "net|" + p.String()
	case SelectorUser:
		if s.SID != "" {
			return "user|sid|" + NormalizeSID(s.SID)
		}
		return "user|" + NormalizeUser(s.Value)
	default:
		if s.SID != "" {
			return "group|sid|" + NormalizeSID(s.SID)
		}
		return "group|" + NormalizeGroup(s.Value)
	}
}

// ParseNetSelector ip/subnet seçicisini normalleştirilmiş bir prefix'e çevirir.
// IPv4-mapped IPv6 adresler ve prefix'ler IPv4'e indirgenir.
func ParseNetSelector(t SelectorType, s string) (netip.Prefix, error) {
	if t == SelectorIP {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("geçersiz IP %q", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("geçersiz subnet %q (CIDR bekleniyor)", s)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("geçersiz subnet %q", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

func normPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// Shared ip'nin çok kullanıcılı olarak işaretlenip işaretlenmediğini döner.
func (rs *RuleSet) Shared(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range rs.shared {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func less(a, b *Rule) bool {
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return a.ID < b.ID
}

func sortEntries(l []entry) {
	sort.SliceStable(l, func(i, j int) bool { return less(l[i].rule, l[j].rule) })
}

func sortNet(l []netRule) {
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].prefix.Bits() != l[j].prefix.Bits() {
			return l[i].prefix.Bits() > l[j].prefix.Bits()
		}
		return less(l[i].rule, l[j].rule)
	})
}

// Resolve, ip adresinden gelen bir sorgu için uygulanacak politikayı belirler.
// Saf fonksiyondur: yalnızca argümanlarına bağlıdır, durum değiştirmez.
//
// Sıra:
//  1. IP'yi kapsayan kilitli (locked) ip/subnet kuralı (en spesifik prefix).
//  2. Etkin oturum varsa: a) kullanıcı kuralı (RADIUS oturumlarında atlanır:
//     hotspot kullanıcı adları AD ad alanından ayrıdır, aynı ad başka kişidir),
//     b) gruplar arasında en yüksek öncelikli grup kuralı.
//  3. ip/subnet kuralı (en spesifik prefix).
//  4. Varsayılan politika.
//
// Çok kullanıcılı olarak işaretlenen adreslerde 2. adım atlanır: oturum olsa
// bile kullanıcı ve grup kurallarına bakılmaz (Decision.Shared).
//
// Zamanlaması o an etkin olmayan kurallar yok sayılır ve bir sonraki adaya geçilir.
func Resolve(ip netip.Addr, sess *Session, rs *RuleSet, now time.Time) Decision {
	ip = ip.Unmap()
	var d Decision
	active := sess.Active(now) && (!sess.IP.IsValid() || sess.IP.Unmap() == ip)
	if rs.Shared(ip) {
		d.Shared, active = true, false
	}
	if active {
		d.Username = sess.Username
	}

	if e, p := matchNet(rs.locked, ip, now, rs.loc); e.rule != nil {
		return d.with(rs, e, ReasonLockedNetwork,
			fmt.Sprintf("Kilitli ağ kuralı %s eşleşti; kullanıcı kimliğine bakılmadı", p))
	}

	if active {
		if sess.Source != SourceRadius {
			if e := rs.users.best(sess.UserSID, sess.Username, NormalizeUser, now, rs.loc); e.rule != nil {
				return d.with(rs, e, ReasonUser, fmt.Sprintf("Kullanıcıya özel kural (%s)", sess.Username))
			}
		}
		var best entry
		var bestGroup string
		for _, g := range sess.Groups {
			e := rs.groups.best(g.SID, g.Name, NormalizeGroup, now, rs.loc)
			if e.rule != nil && (best.rule == nil || less(e.rule, best.rule)) {
				best, bestGroup = e, g.Name
				if bestGroup == "" {
					bestGroup = g.SID
				}
			}
		}
		if best.rule != nil {
			d.Group = bestGroup
			return d.with(rs, best, ReasonGroup,
				fmt.Sprintf("Grup kuralı (%s), kullanıcının grupları arasında en yüksek öncelikli", bestGroup))
		}
	}

	if e, p := matchNet(rs.network, ip, now, rs.loc); e.rule != nil {
		return d.with(rs, e, ReasonNetwork, fmt.Sprintf("Ağ kuralı %s eşleşti", p)+d.sharedNote())
	}

	d.PolicyID = rs.defaultPolicy
	d.Code = ReasonDefault
	switch {
	case active:
		d.Reason = "Kullanıcı veya ağ için kural bulunamadı; varsayılan politika"
	case d.Shared:
		d.Reason = "Ağ kuralı yok; varsayılan politika" + d.sharedNote()
	default:
		d.Reason = "Etkin oturum ve ağ kuralı yok; varsayılan politika"
	}
	return d
}

func (d Decision) sharedNote() string {
	if d.Shared {
		return " (çok kullanıcılı IP: kullanıcı ve grup kuralları uygulanmaz)"
	}
	return ""
}

func (d Decision) with(rs *RuleSet, e entry, code ReasonCode, reason string) Decision {
	d.PolicyID = e.rule.PolicyID
	d.RuleID = e.rule.ID
	d.Selector = rs.labels[e.sel]
	d.Code = code
	d.Reason = reason
	return d
}

func matchNet(l []netRule, ip netip.Addr, now time.Time, loc *time.Location) (entry, netip.Prefix) {
	for _, nr := range l {
		if nr.prefix.Contains(ip) && nr.rule.activeAt(now, loc) {
			return nr.entry, nr.prefix
		}
	}
	return entry{}, netip.Prefix{}
}

func firstActive(l []entry, now time.Time, loc *time.Location) entry {
	for _, e := range l {
		if e.rule.activeAt(now, loc) {
			return e
		}
	}
	return entry{}
}

// DefaultPolicyID derlenmiş kümenin varsayılan politikasını döner.
func (rs *RuleSet) DefaultPolicyID() uint32 { return rs.defaultPolicy }

// Location zamanlamaların değerlendirildiği saat dilimini döner.
func (rs *RuleSet) Location() *time.Location { return rs.loc }
