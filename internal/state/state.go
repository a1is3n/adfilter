// Package state, politika durumunun kaynaktan bağımsız ham hâlini (ayarlar,
// politikalar, kurallar, oturumlar) doğrulayıp engine.Snapshot'a derler.
// Statik YAML (internal/config), API'den gelen gRPC stream'i (internal/nodeclient)
// ve API'nin kendi simülasyonu aynı derleyiciyi kullanır.
package state

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
)

// DefaultExempt, muaf domain listesine her zaman eklenen ters DNS bölgeleridir
// (liste boş bırakılsa da ters sorgular filtrelenmez).
// İç AD domaini ortama özgü olduğundan açıkça eklenmelidir.
var DefaultExempt = []string{"in-addr.arpa", "ip6.arpa"}

const (
	DefaultBlockTTL   = 60
	DefaultSessionTTL = 15 * time.Minute
)

// Settings, genel ayarlardır.
type Settings struct {
	DefaultPolicy uint32   `json:"default_policy"`
	Timezone      string   `json:"timezone"` // boş => policy.DefaultTimezone
	FilterFQDN    string   `json:"filter_fqdn"`
	BlockPageHost string   `json:"block_page_host"`
	BlockPageIPv4 string   `json:"block_page_ipv4"`
	BlockPageIPv6 string   `json:"block_page_ipv6"`
	BlockTTL      *uint32  `json:"block_ttl"`      // nil => DefaultBlockTTL
	ExemptDomains []string `json:"exempt_domains"` // DefaultExempt her zaman eklenir
	LogExempt     bool     `json:"log_exempt"`
	SessionTTL    int      `json:"session_ttl_seconds"` // 0 => DefaultSessionTTL
	// SharedHosts çok kullanıcılı makinelerin IP veya subnet'leridir; bu
	// adreslerde oturum açılmaz ve yalnızca ip/subnet kuralları uygulanır.
	SharedHosts []string `json:"shared_hosts"`

	// Sorgu loglarının saklama süreleri (gün). Ham loglar ve saatlik özetler
	// ayrı tutulur; özetler genellikle daha uzun saklanır. 0 => varsayılan.
	// DNS düğümleri kullanmaz; API ClickHouse tablolarına TTL olarak uygular.
	LogRetentionDays        int `json:"log_retention_days"`
	LogSummaryRetentionDays int `json:"log_summary_retention_days"`

	// BlockPageContact engelleme sayfasındaki "Erişim talebi" e-posta
	// adresidir; boş => bağlantı gösterilmez. DNS düğümleri kullanmaz.
	BlockPageContact string `json:"block_page_contact"`
	// Yönetici token'larının kullanılabilirliği (nil => açık). Web arayüzü
	// rol grupları ayarlarda değil yapılandırmadadır (değiştirilemez).
	// DNS düğümleri kullanmaz.
	AdminTokensEnabled *bool `json:"admin_tokens_enabled"`

	// Graylog: API ve DNS düğümleri kendi loglarını ve audit kayıtlarını
	// GELF TCP ile gönderir (host:port; boş => kapalı). Ham sorgu logları
	// gönderilmez. GELFTLS açıksa sunucu sertifikası sistem kökleri ve iç CA
	// ile doğrulanır.
	GELFAddress string `json:"gelf_address"`
	GELFTLS     bool   `json:"gelf_tls"`

	// Forwarders koşullu yönlendirmelerdir: bu domainler (alt domainleriyle)
	// filtreye girmeden belirtilen DNS sunucularına sorulur. AD domaini ve
	// 10.in-addr.arpa düğümün Corefile'ında ayrıca (API'den bağımsız) yönlendirilir.
	Forwarders []Forwarder `json:"forwarders"`
	// Upstreams dış DNS sunucularıdır (en fazla 4). Boşsa düğümün Corefile'ındaki
	// forward (UPSTREAM_1/2) kullanılır; acil durum modunda da o kullanılır.
	Upstreams []string `json:"upstreams"`
}

// Forwarder bir koşullu yönlendirmedir. Sunucular "ip:port" biçimindedir.
type Forwarder struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

// MaxServers bir yönlendirmedeki ve dış DNS listesindeki en fazla sunucu sayısıdır.
const MaxServers = 4

// NormalizeServer "ip" veya "ip:port" (IPv6 için "[ip]:port") adresini
// "ip:port" biçimine çevirir; port verilmezse 53'tür. Ad (hostname) kabul
// edilmez: çözümlemek için DNS'e ihtiyaç duyulur.
func NormalizeServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return "", fmt.Errorf("geçersiz port: %q", s)
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("DNS sunucusu IP veya IP:port olmalı: %q", s)
	}
	return netip.AddrPortFrom(a.Unmap(), 53).String(), nil
}

// NormalizeServers bir sunucu listesini doğrular (1..MaxServers, tekrarsız).
func NormalizeServers(in []string) ([]string, error) {
	var out []string
	for _, s := range in {
		n, err := NormalizeServer(s)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > MaxServers {
		return nil, fmt.Errorf("en fazla %d DNS sunucusu verilebilir", MaxServers)
	}
	return out, nil
}

// NormalizeForwardDomain koşullu yönlendirme domainini doğrular. Kök, tek
// etiketli adlar (com, local) ve genel sonekler (com.tr, co.uk) reddedilir:
// bütün bir TLD'yi filtresiz başka sunucuya göndermek filtreyi devre dışı
// bırakır. Ters DNS bölgeleri (ör. 168.192.in-addr.arpa) kabul edilir.
func NormalizeForwardDomain(d string) (string, error) {
	if strings.ContainsAny(strings.TrimSpace(d), " \t#!") {
		return "", fmt.Errorf("geçersiz domain: %q", d)
	}
	n, ok := domain.ParseListEntry(d)
	if !ok {
		return "", fmt.Errorf("geçersiz domain: %q", d)
	}
	if !strings.Contains(n, ".") || n == "in-addr.arpa" || n == "ip6.arpa" {
		return "", fmt.Errorf("%q çok geniş: bir alt domain olmalı (ör. ortak.example)", n)
	}
	if !strings.HasSuffix(n, ".arpa") {
		if ps, icann := publicsuffix.PublicSuffix(n); icann && ps == n {
			return "", fmt.Errorf("%q genel bir sonek: bir alt domain olmalı (ör. ortak.%s)", n, n)
		}
	}
	return n, nil
}

// TokensEnabled yönetici token'larının kullanılabilir olup olmadığını döner.
func (s *Settings) TokensEnabled() bool { return s.AdminTokensEnabled == nil || *s.AdminTokensEnabled }

// Log saklama süreleri (gün).
const (
	DefaultLogRetentionDays        = 90
	DefaultLogSummaryRetentionDays = 365
	MaxLogRetentionDays            = 1095 // ham loglar: 3 yıl
	MaxLogSummaryRetentionDays     = 3650 // özetler: 10 yıl
)

// LogRetention ham logların saklama süresini (gün) döner.
func (s *Settings) LogRetention() int {
	if s.LogRetentionDays <= 0 {
		return DefaultLogRetentionDays
	}
	return s.LogRetentionDays
}

// LogSummaryRetention saatlik özetlerin saklama süresini (gün) döner.
func (s *Settings) LogSummaryRetention() int {
	if s.LogSummaryRetentionDays <= 0 {
		return DefaultLogSummaryRetentionDays
	}
	return s.LogSummaryRetentionDays
}

// ParseHosts IP veya CIDR listesini prefix'lere çevirir.
func ParseHosts(hosts []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	var errs []error
	for _, h := range hosts {
		t := policy.SelectorIP
		if strings.Contains(h, "/") {
			t = policy.SelectorSubnet
		}
		p, err := policy.ParseNetSelector(t, strings.TrimSpace(h))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, p)
	}
	return out, errors.Join(errs...)
}

// SessionTTLDuration oturum süresini döner.
func (s *Settings) SessionTTLDuration() time.Duration {
	if s.SessionTTL <= 0 {
		return DefaultSessionTTL
	}
	return time.Duration(s.SessionTTL) * time.Second
}

// NewIndexBuilder yerleşik kategorileri içeren bir indeks oluşturucu döner.
func NewIndexBuilder() *domain.Builder {
	b := domain.NewBuilder()
	for name, ds := range filter.BuiltinCategories {
		id, _ := b.Category(name)
		for _, d := range ds {
			b.Add(id, d)
		}
	}
	return b
}

// Input, Build'in girdisidir.
type Input struct {
	Settings Settings
	Policies []filter.Policy
	Rules    []policy.Rule
	Index    *domain.Index
	// CategoryResponses kategori bazında engelleme cevaplarıdır (kategori adı
	// -> tip); politikadaki tipi o kategori için ezer.
	CategoryResponses map[string]filter.BlockResponse
	Sessions          []policy.Session // ExpiresAt çağıran tarafından ayarlanır
}

// Skipped, BuildPartial'ın atladığı geçersiz bir kayıttır.
type Skipped struct {
	Kind string // "rule" veya "session"
	Key  string // kural ID'si veya oturum IP'si
	Err  error
}

func (s Skipped) Error() string {
	if s.Kind == "session" {
		return fmt.Sprintf("oturum %s: %v", s.Key, s.Err)
	}
	return fmt.Sprintf("kural %s: %v", s.Key, s.Err)
}

// Build girdiyi doğrular ve derler. Herhangi bir hata (atlanacak bir kural
// veya oturum dahil) tüm girdiyi geçersiz kılar. Yazma doğrulaması ve statik
// YAML bunu kullanır: geçersiz kayıt kabul edilmez.
func Build(in Input) (*engine.Snapshot, error) {
	snap, skipped, err := BuildPartial(in)
	if err != nil {
		return nil, err
	}
	if len(skipped) > 0 {
		errs := make([]error, len(skipped))
		for i, s := range skipped {
			errs[i] = s
		}
		return nil, errors.Join(errs...)
	}
	return snap, nil
}

// BuildPartial girdiyi derler. Yapısal hatalar (ayarlar, politikalar,
// varsayılan politika) girdinin tamamını geçersiz kılar ve err döner. Tek bir
// kuralın veya oturumun hatası yalnızca o kaydı düşürür: kayıt skipped
// listesinde döner, kalanlardan snapshot üretilir. Düğümler ve API'nin
// simülasyonu bunu kullanır; böylece tek bozuk kayıt (ör. doğrulanmadan
// yazılmış bir oturum) yeni snapshot'ın dağıtılmasını durdurmaz.
func BuildPartial(in Input) (*engine.Snapshot, []Skipped, error) {
	var errs []error
	var skipped []Skipped
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	skipRule := func(id uint32, format string, a ...any) {
		skipped = append(skipped, Skipped{Kind: "rule", Key: fmt.Sprint(id), Err: fmt.Errorf(format, a...)})
	}
	skipSession := func(ip string, format string, a ...any) {
		skipped = append(skipped, Skipped{Kind: "session", Key: ip, Err: fmt.Errorf(format, a...)})
	}
	st := &in.Settings

	tz := st.Timezone
	if tz == "" {
		tz = policy.DefaultTimezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		fail("timezone: %v", err)
	}

	snap := &engine.Snapshot{
		LoadedAt:   time.Now(),
		Categories: in.Index,
		Policies:   map[uint32]*filter.Compiled{},
		Sessions:   map[netip.Addr]*policy.Session{},
		BlockTTL:   DefaultBlockTTL,
		LogExempt:  st.LogExempt,
	}
	if snap.Categories == nil {
		snap.Categories = NewIndexBuilder().Build()
	}
	if st.BlockTTL != nil {
		snap.BlockTTL = *st.BlockTTL
	}

	if st.BlockPageIPv4 != "" {
		a, err := netip.ParseAddr(st.BlockPageIPv4)
		if a = a.Unmap(); err != nil || !a.Is4() {
			fail("block page IPv4 geçersiz: %q", st.BlockPageIPv4)
		}
		snap.BlockPageIPv4 = a
	}
	if st.BlockPageIPv6 != "" {
		a, err := netip.ParseAddr(st.BlockPageIPv6)
		if err != nil || !a.Is6() || a.Is4In6() {
			fail("block page IPv6 geçersiz: %q", st.BlockPageIPv6)
		}
		snap.BlockPageIPv6 = a
	}

	if len(st.Upstreams) > 0 {
		if snap.Upstreams, err = NormalizeServers(st.Upstreams); err != nil {
			fail("dış DNS sunucuları: %v", err)
		}
	}
	for _, f := range st.Forwarders {
		d, err := NormalizeForwardDomain(f.Domain)
		if err != nil {
			fail("koşullu yönlendirme: %v", err)
			continue
		}
		srv, err := NormalizeServers(f.Servers)
		if err == nil && len(srv) == 0 {
			err = errors.New("sunucu yok")
		}
		if err != nil {
			fail("koşullu yönlendirme %s: %v", d, err)
			continue
		}
		if snap.Forwarders == nil {
			snap.Forwarders = map[string][]string{}
		}
		snap.Forwarders[d] = srv
	}

	exempt := append(slices.Clone(DefaultExempt), st.ExemptDomains...)
	for _, h := range []string{st.FilterFQDN, st.BlockPageHost} {
		if h != "" {
			exempt = append(exempt, h)
		}
	}
	if snap.Exempt, err = domain.NewSet(exempt...); err != nil {
		fail("muaf domainler: %v", err)
	}
	for cat, r := range in.CategoryResponses {
		switch {
		case !r.Valid():
			fail("kategori %s: geçersiz engelleme cevabı %q", cat, r)
		case r == filter.RespBlockPage && !snap.BlockPageIPv4.IsValid() && !snap.BlockPageIPv6.IsValid():
			fail("kategori %s: block_page cevabı için block page IPv4 veya IPv6 adresi gerekli", cat)
		}
	}

	for _, p := range in.Policies {
		if p.ID == 0 {
			fail("politika %q: id 0 olamaz", p.Name)
			continue
		}
		if _, dup := snap.Policies[p.ID]; dup {
			fail("politika %d birden fazla tanımlı", p.ID)
			continue
		}
		cp, err := filter.Compile(p, snap.Categories, in.CategoryResponses)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if cp.BlockResponse == filter.RespBlockPage && !snap.BlockPageIPv4.IsValid() && !snap.BlockPageIPv6.IsValid() {
			fail("politika %d: block_page cevabı için block page IPv4 veya IPv6 adresi gerekli", p.ID)
		}
		snap.Policies[p.ID] = cp
	}
	if st.DefaultPolicy == 0 {
		fail("varsayılan politika belirtilmeli")
	} else if _, ok := snap.Policies[st.DefaultPolicy]; !ok {
		fail("varsayılan politika %d tanımlı değil", st.DefaultPolicy)
	}

	seenRule := map[uint32]bool{}
	rules := make([]policy.Rule, 0, len(in.Rules))
	for _, r := range in.Rules {
		if r.ID == 0 {
			skipRule(0, "%q: id 0 olamaz", r.Selector)
			continue
		}
		if seenRule[r.ID] {
			skipRule(r.ID, "birden fazla tanımlı")
			continue
		}
		seenRule[r.ID] = true
		if _, ok := snap.Policies[r.PolicyID]; !ok {
			skipRule(r.ID, "politika %d tanımlı değil", r.PolicyID)
			continue
		}
		rules = append(rules, r)
	}
	shared, err := ParseHosts(st.SharedHosts)
	if err != nil {
		fail("çok kullanıcılı IP'ler: %v", err)
	}
	if loc != nil {
		rs, rerrs := policy.Compile(rules, policy.Options{DefaultPolicyID: st.DefaultPolicy, Location: loc, Shared: shared})
		for _, e := range rerrs {
			skipped = append(skipped, Skipped{Kind: "rule", Key: fmt.Sprint(e.RuleID), Err: e.Err})
		}
		snap.Rules = rs
	}

	for i := range in.Sessions {
		s := in.Sessions[i]
		ip := s.IP.Unmap()
		if !ip.IsValid() || ip.Zone() != "" {
			skipSession(s.IP.String(), "geçersiz IP %q", s.IP)
			continue
		}
		if _, dup := snap.Sessions[ip]; dup {
			skipSession(ip.String(), "aynı IP için birden fazla oturum")
			continue
		}
		if err := ValidateSession(&s); err != nil {
			skipSession(ip.String(), "%v", err)
			continue
		}
		s.IP = ip
		snap.Sessions[ip] = &s
	}

	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	return snap, skipped, nil
}

// ValidateSession oturumun kullanıcı ve grup alanlarını doğrular.
func ValidateSession(s *policy.Session) error {
	if policy.NormalizeUser(s.Username) == "" {
		return fmt.Errorf("kullanıcı adı boş")
	}
	if s.UserSID != "" && !policy.ValidSID(s.UserSID) {
		return fmt.Errorf("geçersiz kullanıcı SID %q", s.UserSID)
	}
	for _, g := range s.Groups {
		if g.SID != "" && !policy.ValidSID(g.SID) {
			return fmt.Errorf("geçersiz grup SID %q", g.SID)
		}
		if g.Name == "" && g.SID == "" {
			return fmt.Errorf("boş grup")
		}
	}
	return nil
}
