package state

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
)

// CategoryMeta bir kategorinin meta verisidir; domain listesi içerik özetiyle
// (SHA256) ayrıca alınır.
type CategoryMeta struct {
	ID     uint32 `json:"id"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"` // boş => liste yok
	Count  uint32 `json:"count"`
	// BlockResponse kategori bazında engelleme cevabıdır; boş => politikadaki.
	BlockResponse filter.BlockResponse `json:"block_response,omitempty"`
}

// Touch bir oturumun yalnızca last_seen güncellemesidir.
type Touch struct {
	IP       netip.Addr `json:"ip"`
	LastSeen time.Time  `json:"last_seen"`
}

// Delta, kontrol düzleminden gelen bir durum güncellemesidir. Full ise model
// tamamen bununla değiştirilir.
type Delta struct {
	Version    uint64
	Full       bool
	Settings   *Settings
	Policies   []filter.Policy
	Rules      []policy.Rule
	Categories []CategoryMeta
	Sessions   []policy.Session

	DeletedPolicies   []uint32
	DeletedRules      []uint32
	DeletedCategories []uint32
	DeletedSessions   []netip.Addr

	Touches []Touch
}

// Empty deltanın hiçbir değişiklik taşımadığını döner.
func (d *Delta) Empty() bool {
	return !d.Full && d.Settings == nil && len(d.Policies)+len(d.Rules)+len(d.Categories)+len(d.Sessions)+
		len(d.DeletedPolicies)+len(d.DeletedRules)+len(d.DeletedCategories)+len(d.DeletedSessions)+len(d.Touches) == 0
}

// Model, bir düğümün ham politika durumudur. JSON olarak diske yazılabilir.
type Model struct {
	Version    uint64                        `json:"version"`
	UpdatedAt  time.Time                     `json:"updated_at"`
	Settings   Settings                      `json:"settings"`
	Policies   map[uint32]filter.Policy      `json:"policies"`
	Rules      map[uint32]policy.Rule        `json:"rules"`
	Categories map[uint32]CategoryMeta       `json:"categories"`
	Sessions   map[netip.Addr]policy.Session `json:"sessions"`
}

// NewModel boş bir model döner.
func NewModel() *Model {
	return &Model{
		Policies:   map[uint32]filter.Policy{},
		Rules:      map[uint32]policy.Rule{},
		Categories: map[uint32]CategoryMeta{},
		Sessions:   map[netip.Addr]policy.Session{},
	}
}

// Clone modelin bağımsız bir kopyasını döner (haritalar kopyalanır; değerler
// değiştirilmeden paylaşılır).
func (m *Model) Clone() *Model {
	c := *m
	c.Policies = maps.Clone(m.Policies)
	c.Rules = maps.Clone(m.Rules)
	c.Categories = maps.Clone(m.Categories)
	c.Sessions = maps.Clone(m.Sessions)
	c.Settings.ExemptDomains = slices.Clone(m.Settings.ExemptDomains)
	c.Settings.SharedHosts = slices.Clone(m.Settings.SharedHosts)
	return &c
}

// Apply deltayı modele uygular. Full deltada önceki içerik atılır.
// Yalnızca touch içeren deltalar sürümü değiştirmez.
func (m *Model) Apply(d *Delta) {
	if d.Full {
		*m = *NewModel()
	}
	if d.Settings != nil {
		m.Settings = *d.Settings
	}
	for _, p := range d.Policies {
		m.Policies[p.ID] = p
	}
	for _, r := range d.Rules {
		m.Rules[r.ID] = r
	}
	for _, c := range d.Categories {
		m.Categories[c.ID] = c
	}
	for _, s := range d.Sessions {
		s.IP = s.IP.Unmap()
		m.Sessions[s.IP] = s
	}
	for _, id := range d.DeletedPolicies {
		delete(m.Policies, id)
	}
	for _, id := range d.DeletedRules {
		delete(m.Rules, id)
	}
	for _, id := range d.DeletedCategories {
		delete(m.Categories, id)
	}
	for _, ip := range d.DeletedSessions {
		delete(m.Sessions, ip.Unmap())
	}
	for _, t := range d.Touches {
		ip := t.IP.Unmap()
		if s, ok := m.Sessions[ip]; ok && t.LastSeen.After(s.LastSeen) {
			s.LastSeen = t.LastSeen
			m.Sessions[ip] = s
		}
	}
	if d.Version != 0 {
		m.Version = d.Version
	}
	m.UpdatedAt = time.Now()
}

// ListSource, içerik özetiyle kategori domain listesini açar. Dönen okuyucu
// normalleştirilmiş, satır başına bir domain içeren düz metindir.
type ListSource interface {
	OpenList(sha256 string) (io.ReadCloser, error)
}

// ErrListMissing, bir kategori listesi henüz yerelde bulunmadığında döner.
var ErrListMissing = errors.New("kategori listesi yerelde yok")

// Compiler modelleri Snapshot'a derler. Kategori indeksi pahalı olduğundan
// kategori kümesi (ad + özet) değişmedikçe yeniden kullanılır.
//
// Bir kategorinin listesi açılamazsa (dosya kayıp veya bozuk) derleme
// başarısız olmaz: o kategori eşleşmez, OnMissing çağrılır ve Missing()
// listesinde görünür. Eksik liste sonradan gelirse (yeniden indirilince)
// en geç MissingRetry sonra indeks yeniden kurulur.
type Compiler struct {
	Lists ListSource
	// OnMissing her derlemede açılamayan liste için çağrılır (log/metrik).
	OnMissing func(category, sha string, err error)
	// MissingRetry eksik liste varken indeksin yeniden denenme aralığıdır
	// (varsayılan 30 sn).
	MissingRetry time.Duration

	mu      sync.Mutex
	idxKey  string
	idx     *domain.Index
	missing []string // açılamayan kategoriler
	builtAt time.Time
}

// Missing listesi açılamayan kategorileri döner.
func (c *Compiler) Missing() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.missing)
}

// Build modeli derler. now, oturum sürelerinin hesaplanması içindir. Geçersiz
// kural ve oturumlar atlanır ve skipped listesinde döner (bkz. BuildPartial);
// err yalnızca yapısal hatalarda doludur.
func (c *Compiler) Build(m *Model, now time.Time) (*engine.Snapshot, []Skipped, error) {
	idx, err := c.index(m)
	if err != nil {
		return nil, nil, err
	}
	snap, skipped, err := BuildPartial(m.Input(idx, now))
	if err != nil {
		return nil, nil, err
	}
	snap.Version = m.Version
	return snap, skipped, nil
}

// Input modeli Build girdisine çevirir: kategori cevapları, politikalar ve
// kurallar ID sırasında, oturumlar now itibarıyla süresi dolmamış olanlar.
// idx nil olabilir (Build yerleşik kategorilerle boş indeks kullanır).
func (m *Model) Input(idx *domain.Index, now time.Time) Input {
	ttl := m.Settings.SessionTTLDuration()
	in := Input{Settings: m.Settings, Index: idx}
	for _, cm := range m.Categories {
		if cm.BlockResponse != "" {
			if in.CategoryResponses == nil {
				in.CategoryResponses = map[string]filter.BlockResponse{}
			}
			in.CategoryResponses[cm.Name] = cm.BlockResponse
		}
	}
	for _, id := range slices.Sorted(maps.Keys(m.Policies)) {
		in.Policies = append(in.Policies, m.Policies[id])
	}
	for _, id := range slices.Sorted(maps.Keys(m.Rules)) {
		in.Rules = append(in.Rules, m.Rules[id])
	}
	for _, s := range m.Sessions {
		s.ExpiresAt = s.LastSeen.Add(ttl)
		if !now.Before(s.ExpiresAt) {
			continue // süresi dolmuş
		}
		in.Sessions = append(in.Sessions, s)
	}
	return in
}

func (c *Compiler) index(m *Model) (*domain.Index, error) {
	cats := slices.SortedFunc(maps.Values(m.Categories), func(a, b CategoryMeta) int { return strings.Compare(a.Name, b.Name) })
	var key strings.Builder
	total := 0
	for _, cm := range cats {
		fmt.Fprintf(&key, "%s=%s;", cm.Name, cm.SHA256)
		total += int(cm.Count)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	retry := c.MissingRetry
	if retry <= 0 {
		retry = 30 * time.Second
	}
	if c.idx != nil && c.idxKey == key.String() && (len(c.missing) == 0 || time.Since(c.builtAt) < retry) {
		return c.idx, nil
	}
	b := NewIndexBuilder()
	b.Grow(total)
	var missing []string
	for _, cm := range cats {
		id, err := b.Category(cm.Name)
		if err != nil {
			return nil, err
		}
		if cm.SHA256 == "" {
			continue
		}
		if err := c.readList(b, id, cm); err != nil {
			missing = append(missing, cm.Name)
			if c.OnMissing != nil {
				c.OnMissing(cm.Name, cm.SHA256, err)
			}
		}
	}
	c.idx, c.idxKey, c.missing, c.builtAt = b.Build(), key.String(), missing, time.Now()
	return c.idx, nil
}

// readList kategorinin listesini indekse ekler. Okuma yarıda hata verirse
// eklenenler kalır; liste bütün olarak eksik sayılır ve sonra yeniden denenir.
func (c *Compiler) readList(b *domain.Builder, id int, cm CategoryMeta) error {
	if c.Lists == nil {
		return ErrListMissing
	}
	rc, err := c.Lists.OpenList(cm.SHA256)
	if err != nil {
		return err
	}
	defer rc.Close()
	return domain.ReadList(rc, func(d string) { b.Add(id, d) })
}
