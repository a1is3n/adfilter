// Package nodestatus, DNS düğümlerinin kontrol düzlemine düzenli olarak
// bildirdiği durum raporudur (POST /v1/status, düğüm düzlemi). Sistem durumu
// sayfası ve e-posta uyarıları bu raporları kullanır.
package nodestatus

import (
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/querylog"
)

// Interval düğümün rapor gönderme aralığıdır.
const Interval = 30 * time.Second

// Episode bir acil durum modu dönemidir. End sıfırsa sürüyor.
type Episode struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end,omitzero"`
	Loaded  []string  `json:"loaded,omitempty"`  // diskten yüklenen listeler
	Missing []string  `json:"missing,omitempty"` // bulunamayan listeler
}

// Report bir düğümün anlık durumudur.
type Report struct {
	Node      string    `json:"node"`       // düğümün kendi bildirdiği ad (hostname)
	Version   uint64    `json:"version"`    // uygulanan snapshot sürümü; 0 => acil durum
	StartedAt time.Time `json:"started_at"` // süreç başlangıcı
	// Emergency düğümün başlangıçtan beri yaşadığı acil durum dönemleridir
	// (en fazla son 10). Düğüm acil durumdayken API'ye ulaşamadığı için bu
	// dönemler genellikle sona erdikten sonra bildirilir.
	Emergency    []Episode        `json:"emergency,omitempty"`
	MissingLists int              `json:"missing_lists"`
	Log          *querylog.Status `json:"log,omitempty"` // nil => sorgu loglama kapalı
	GELFDropped  uint64           `json:"gelf_dropped"`
	// DNS paneldeki koşullu yönlendirme ve dış DNS sunucularının durumudur.
	DNS []DNSServer `json:"dns,omitempty"`
}

// DNSServer bir yönlendirme veya dış DNS sunucusunun düğümdeki durumudur.
type DNSServer struct {
	Domain string `json:"domain,omitempty"` // boş => dış DNS sunucusu
	Addr   string `json:"addr"`
	Down   bool   `json:"down"` // art arda başarısız; sağlık denetimi sürüyor
}

// Entry API'nin bir düğüm için tuttuğu son rapordur.
type Entry struct {
	TokenID    int32     `json:"token_id"`
	Name       string    `json:"name"` // token adı
	Addr       string    `json:"addr"`
	ReceivedAt time.Time `json:"received_at"`
	Report     Report    `json:"report"`
}

// Registry son raporları bellekte tutar (API yeniden başlarsa düğümler
// 30 sn içinde yeniden bildirir).
type Registry struct {
	mu      sync.Mutex
	entries map[int32]Entry
	// OnReport her yeni raporda çağrılır (uyarılar için); prev ilk raporda nil.
	OnReport func(e Entry, prev *Entry)
}

// Put raporu kaydeder.
func (r *Registry) Put(e Entry) {
	r.mu.Lock()
	if r.entries == nil {
		r.entries = map[int32]Entry{}
	}
	var prev *Entry
	if p, ok := r.entries[e.TokenID]; ok {
		prev = &p
	}
	r.entries[e.TokenID] = e
	cb := r.OnReport
	r.mu.Unlock()
	if cb != nil {
		cb(e, prev)
	}
}

// Get bir düğümün son raporunu döner.
func (r *Registry) Get(tokenID int32) (Entry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[tokenID]
	return e, ok
}

// All tüm son raporları döner.
func (r *Registry) All() map[int32]Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[int32]Entry, len(r.entries))
	for k, v := range r.entries {
		out[k] = v
	}
	return out
}

// Delete iptal edilen düğümün raporunu siler.
func (r *Registry) Delete(tokenID int32) {
	r.mu.Lock()
	delete(r.entries, tokenID)
	r.mu.Unlock()
}
