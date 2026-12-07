// Package policy, bir DNS sorgusuna hangi politikanın uygulanacağını belirleyen
// saf (yan etkisiz) kural çözümleyicisini içerir. Aynı kod hem DNS plugin'inde
// hem de yönetim arayüzündeki simülasyon ekranında kullanılır.
package policy

import (
	"net/netip"
	"strings"
	"time"
)

// SelectorType bir kuralın neye göre eşleştiğini belirtir.
type SelectorType string

const (
	SelectorUser   SelectorType = "user"
	SelectorGroup  SelectorType = "group"
	SelectorIP     SelectorType = "ip"
	SelectorSubnet SelectorType = "subnet"
)

// MaxSelectors bir kuraldaki en fazla seçici sayısıdır.
const MaxSelectors = 100

// MaxSchedules bir kuraldaki en fazla zaman aralığı sayısıdır.
const MaxSchedules = 20

// Selector kuralın neye uygulanacağını belirten tek bir eşleşme koşuludur.
type Selector struct {
	Type  SelectorType
	Value string // kullanıcı/grup için gösterim adı (sAMAccountName), ip/subnet için adres
	// SID, kullanıcı/grup seçicisinin asıl anahtarıdır (objectSID). Boşsa Value
	// adına göre (büyük/küçük harf duyarsız) eşleşir; doluysa yalnızca SID ile eşleşir.
	SID string
}

// String seçiciyi log ve olaylar için "tür:değer" olarak yazar (ör.
// "group:Destek_Bilgi", "subnet:10.0.5.0/24"); adsız SID'li seçicide SID.
func (s Selector) String() string {
	v := s.Value
	if v == "" {
		v = s.SID
	}
	return string(s.Type) + ":" + v
}

// Rule, PostgreSQL'deki kural tablosunun bir satırıdır.
//
// Bir kural birden çok seçici taşıyabilir; türler karışık olabilir. Her seçici
// çözümlemede kendi adımında (kilitli ağ, kullanıcı, grup, ağ) aynı kuralın
// ayrı bir girişi gibi değerlendirilir: davranış, aynı politika, öncelik ve
// zamanlamayla N tane tek seçicili kuralla aynıdır.
//
// Priority: küçük değer daha yüksek önceliktir (1, 2'den önce gelir). Bu, arayüzdeki
// sürükle-bırak sıralamasıyla birebir örtüşür. Eşitlikte küçük ID kazanır.
type Rule struct {
	ID uint32
	// Selectors kuralın seçicileridir. Boşsa aşağıdaki tek seçici alanları
	// kullanılır (statik YAML yapılandırması ve eski düğüm protokolü).
	Selectors    []Selector
	SelectorType SelectorType
	Selector     string
	SID          string
	PolicyID     uint32
	Priority     int
	// Locked kuralın ip/subnet seçicilerini kilitli ağ adımına alır; aynı
	// kuraldaki kullanıcı/grup seçicileri normal adımlarında kalır.
	Locked  bool
	Enabled bool
	// Schedules kuralın zaman aralıklarıdır; herhangi biri tutarsa kural
	// etkindir. Boşsa Schedule tek aralıktır (nil => her zaman etkin; statik
	// YAML ve eski düğüm protokolü).
	Schedules []Schedule
	Schedule  *Schedule
	Comment   string
}

// Scheds kuralın zaman aralıklarını döner (Schedules boşsa Schedule'dan);
// boş => her zaman etkin.
func (r *Rule) Scheds() []Schedule {
	if len(r.Schedules) > 0 {
		return r.Schedules
	}
	if r.Schedule != nil {
		return []Schedule{*r.Schedule}
	}
	return nil
}

// ActiveRange t anında tutan ilk aralığın sırasını döner; zamanlamasız
// kuralda 0, hiçbiri tutmuyorsa -1.
func (r *Rule) ActiveRange(t time.Time, loc *time.Location) int {
	if len(r.Schedules) == 0 {
		if r.Schedule.ActiveAt(t, loc) {
			return 0
		}
		return -1
	}
	for i := range r.Schedules {
		if r.Schedules[i].ActiveAt(t, loc) {
			return i
		}
	}
	return -1
}

// activeAt kuralın t anında etkin olup olmadığını döner (sorgu yolu; bellek ayırmaz).
func (r *Rule) activeAt(t time.Time, loc *time.Location) bool {
	if len(r.Schedules) == 0 {
		return r.Schedule.ActiveAt(t, loc)
	}
	for i := range r.Schedules {
		if r.Schedules[i].ActiveAt(t, loc) {
			return true
		}
	}
	return false
}

// Primary kuralın tek seçici alanlarına yazılan temsilci seçicisidir: ilk
// seçici, kilitli kuralda ilk ip/subnet seçicisi. Seçicileri tanımayan eski
// düğümler ve eski API sürümü yalnızca bunu görür.
func (r *Rule) Primary() Selector {
	sels := r.Sels()
	if r.Locked {
		for _, s := range sels {
			if s.Type == SelectorIP || s.Type == SelectorSubnet {
				return s
			}
		}
	}
	return sels[0]
}

// Sels kuralın seçicilerini döner (Selectors boşsa tek seçici alanlarından).
func (r *Rule) Sels() []Selector {
	if len(r.Selectors) > 0 {
		return r.Selectors
	}
	return []Selector{{Type: r.SelectorType, Value: r.Selector, SID: r.SID}}
}

// Group, kullanıcının üye olduğu (nested dahil) bir AD grubudur.
type Group struct {
	SID  string `json:"sid,omitempty"` // objectSID, ör. S-1-5-21-...-1105; bilinmiyorsa boş
	Name string `json:"name"`          // sAMAccountName, gösterim ve SID'siz kurallar için
}

// Session, bir IP adresindeki doğrulanmış kullanıcı oturumudur.
type Session struct {
	IP       netip.Addr // geçersizse (zero) IP kontrolü yapılmaz
	Username string
	UserSID  string
	Groups   []Group
	// Source oturumun kaynağıdır; "" veya "heartbeat" AD kullanıcısı,
	// SourceRadius hotspot (RADIUS) kullanıcısı. RADIUS kullanıcı adları AD
	// ad alanından ayrı olduğundan bu oturumlarda kullanıcı kuralı eşlenmez.
	Source    string
	LastSeen  time.Time
	ExpiresAt time.Time
}

// SourceRadius, RADIUS (hotspot) kaynaklı oturumların Session.Source değeridir.
const SourceRadius = "radius"

// Active, oturumun verilen anda geçerli olup olmadığını döner.
func (s *Session) Active(now time.Time) bool {
	return s != nil && s.Username != "" && now.Before(s.ExpiresAt)
}

// ReasonCode, kararın hangi adımda verildiğini makine tarafından okunabilir şekilde belirtir.
type ReasonCode string

const (
	ReasonLockedNetwork ReasonCode = "locked_network"
	ReasonUser          ReasonCode = "user"
	ReasonGroup         ReasonCode = "group"
	ReasonNetwork       ReasonCode = "network"
	ReasonDefault       ReasonCode = "default"
)

// Decision, Resolve'un sonucudur.
type Decision struct {
	PolicyID uint32
	RuleID   uint32 // 0 => varsayılan politika
	Code     ReasonCode
	Reason   string // arayüzde gösterilecek Türkçe açıklama

	// Loglama için: oturum etkinse kullanıcı adı (kilitli ağ kuralı uygulansa bile),
	// kural bir grup kuralıysa eşleşen grup ve kuralın eşleşen seçicisi
	// (Selector.String; varsayılan politikada boş).
	Username string
	Group    string
	Selector string
	// Shared, IP çok kullanıcılı olarak işaretli olduğu için oturuma
	// bakılmadığını belirtir.
	Shared bool
}

// NormalizeUser kullanıcı adını karşılaştırma için normalleştirir:
// "CORP\ahmet", "ahmet@CORP.LOCAL" ve "Ahmet" hepsi "ahmet" olur.
func NormalizeUser(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// NormalizeSID SID'i karşılaştırma için normalleştirir.
func NormalizeSID(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}

// ValidSID, s'nin "S-1-..." biçiminde bir SID olup olmadığını kabaca doğrular.
func ValidSID(s string) bool {
	parts := strings.Split(NormalizeSID(s), "-")
	if len(parts) < 3 || parts[0] != "S" {
		return false
	}
	for _, p := range parts[1:] {
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// NormalizeGroup grup adını karşılaştırma için normalleştirir (büyük/küçük harf duyarsız).
func NormalizeGroup(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
