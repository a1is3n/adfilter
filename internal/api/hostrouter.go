package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/blockpage"
	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/ratelimit"
	"github.com/a1is3n/adfilter/internal/store"
)

// Host yönlendirmesi: panel, API ve heartbeat yalnızca panel adlarıyla
// (PanelHosts; Host başlığı ve TLS SNI) sunulur. Başka herhangi bir adla gelen
// istek — engellenip filtre IP'sine çözülen domainler — engelleme sayfasını
// görür; panel yolları, çerezler ve token'lar o adlarla hiç değerlendirilmez.
// Bu ayrıca DNS rebinding'e karşı korur.

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

// isPanel isteğin panel adına geldiğini denetler. SNI gönderildiyse o da
// panel adı olmalıdır (farklı SNI + panel Host'u ile "domain fronting" yok).
func (s *Server) isPanel(r *http.Request) bool {
	if !s.panelHost(hostOnly(r.Host)) {
		return false
	}
	if r.TLS != nil && r.TLS.ServerName != "" && !s.panelHost(hostOnly(r.TLS.ServerName)) {
		return false
	}
	return true
}

func (s *Server) panelHost(h string) bool {
	for _, p := range s.PanelHosts {
		if h == p {
			return true
		}
	}
	return false
}

// hostRouter HTTPS (443) yönlendiricisidir.
func (s *Server) hostRouter(panel http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.isPanel(r):
			panel.ServeHTTP(w, r)
		case isLoopback(hostOnly(r.Host)) && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz"):
			// Konteyner sağlık denetimi (yerel).
			panel.ServeHTTP(w, r)
		default:
			s.blockPage(w, r)
		}
	})
}

// HTTPHandler 80 portudur: panel adı HTTPS'e yönlendirilir, diğer adlar
// engelleme sayfasını görür (HTTP'de sertifika uyarısı olmadan).
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.panelHost(hostOnly(r.Host)) {
			target := "https://" + hostOnly(r.Host) + r.URL.RequestURI()
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, target, http.StatusMovedPermanently)
			return
		}
		s.blockPage(w, r)
	})
}

// blockPageLimit, bir IP'nin dakikada kaç engelleme sayfası isteğinin
// veritabanına gidebileceğidir. Sayfa kimlik doğrulamasız ve tüm LAN'a
// açıktır; sınırın üstündeki istekler veritabanına ve çözümleyiciye gitmeden
// açıklamasız sayfa alır, böylece bir istemci bağlantı havuzunu tüketemez.
const blockPageLimit = 60

// blockPageState engelleme sayfasının isteğe bağlı durumudur: IP başına hız
// sınırı ve durum sürümüne bağlı iletişim adresi önbelleği.
type blockPageState struct {
	once  sync.Once
	limit *ratelimit.Limiter

	mu      sync.Mutex
	loaded  bool   // contact en az bir kez okundu (boş adres de geçerlidir)
	version uint64 // contact'ın okunduğu durum sürümü
	contact string
	lastGC  time.Time
}

func (b *blockPageState) allow(ip netip.Addr, now time.Time) bool {
	b.once.Do(func() { b.limit = ratelimit.New(blockPageLimit, time.Minute) })
	b.mu.Lock()
	if now.Sub(b.lastGC) > time.Minute {
		b.lastGC = now
		b.limit.GC(now)
	}
	b.mu.Unlock()
	return b.limit.Allow(ip, now)
}

func (b *blockPageState) cached() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.contact
}

// contact ayarlardaki iletişim adresini döner; durum sürümü değişmedikçe
// (ayar değişikliği sürümü artırır) veritabanına gitmez.
func (s *Server) contact(ctx context.Context, version uint64) string {
	s.bp.mu.Lock()
	if s.bp.loaded && s.bp.version == version {
		c := s.bp.contact
		s.bp.mu.Unlock()
		return c
	}
	old := s.bp.contact
	s.bp.mu.Unlock()
	// Veritabanı okuması kilit dışında: yavaş bir sorgu diğer istekleri
	// (hız sınırına takılanlar dahil) bekletmez.
	st, err := s.Store.GetSettings(ctx)
	if err != nil {
		return old
	}
	s.bp.mu.Lock()
	s.bp.loaded, s.bp.version, s.bp.contact = true, version, st.BlockPageContact
	s.bp.mu.Unlock()
	return st.BlockPageContact
}

// blockPage engellenen domainin sayfasını üretir: istemcinin IP'si ve
// domain için kararı DNS düğümleriyle aynı çözümleyiciyle yeniden hesaplar.
func (s *Server) blockPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/favicon.ico" || r.URL.Path == "/robots.txt" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ip, _ := netip.ParseAddr(remoteAddr(r))
	ip = ip.Unmap()
	now := time.Now()
	d := blockpage.Data{Domain: hostOnly(r.Host), ClientIP: ip.String(), Time: now, Contact: s.bp.cached()}
	if d.Contact == "" {
		d.Contact = blockpage.DefaultContact
	}
	if !s.bp.allow(ip, now) {
		blockpage.Render(w, d) // sınır aşıldı: açıklamasız sayfa, veritabanı sorgusu yok
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	snap, err := s.sim.snapshot(ctx)
	if err != nil {
		s.Log.Warn("engelleme sayfası: durum derlenemedi", "err", err)
		blockpage.Render(w, d)
		return
	}
	if c := s.contact(ctx, snap.Version); c != "" {
		d.Contact = c
	}
	if qname, ok := domain.Normalize(d.Domain); ok && ip.IsValid() {
		s.explain(ctx, &d, snap, ip, qname, now)
	}
	blockpage.Render(w, d)
}

// explain sayfadaki kategori, kural, politika ve kullanıcıyı doldurur.
func (s *Server) explain(ctx context.Context, d *blockpage.Data, snap *engine.Snapshot, ip netip.Addr, qname string, now time.Time) {
	var sess *policy.Session
	radius := false
	if a, ok, err := s.Store.SessionAt(ctx, ip, now); err == nil && ok {
		radius = a.Source == store.SourceRadius
		sess = &policy.Session{IP: ip, Username: a.Username, UserSID: a.UserSID, Groups: a.Groups, Source: a.Source,
			ExpiresAt: a.ExpiresAt}
	}
	res := snap.DecideWithSession(ip, sess, qname, now)
	if res.Exempt {
		return
	}
	dec := res.Decision
	if !dec.Shared {
		d.Username = dec.Username // çok kullanıcılı IP'de gösterilmez
		if radius {
			// RADIUS kullanıcı adı kimlik numarası olabilir; sayfa düz HTTP ile
			// de sunulur ve IP paylaşılıyor olabilir: paneldeki gibi maskelenir.
			d.Username = store.MaskUsername(dec.Username)
		}
	}
	if res.Policy != nil {
		d.Policy = res.Policy.Name
	}
	if !res.Blocked() {
		return
	}
	d.Blocked = true
	d.Reason = res.Explanation()
	if cat := res.Verdict.Category; cat != "" {
		d.Category = s.categoryLabel(ctx, cat)
	}
	if dec.RuleID != 0 {
		d.Rule = fmt.Sprintf("Kural #%d", dec.RuleID)
		// Kuralın eşleşen seçicisi ("group:IT"); kural birden çok seçici taşıyabilir.
		if t, v, ok := strings.Cut(dec.Selector, ":"); ok {
			kind := map[string]string{"user": "Kullanıcı kuralı", "group": "Grup kuralı", "ip": "IP kuralı",
				"subnet": "Ağ kuralı"}[t]
			d.Rule = fmt.Sprintf("%s: %s (#%d)", kind, v, dec.RuleID)
		}
	}
}

// categoryLabel "kumar (gambling)" biçiminde gösterim adı üretir.
func (s *Server) categoryLabel(ctx context.Context, name string) string {
	switch name {
	case "custom-blacklist":
		return "Politikanın kara listesi"
	case "doh-canary":
		return "DoH engeli"
	case "not-allowlisted":
		return "Beyaz listede yok (yalnızca beyaz liste)"
	}
	c, err := s.Store.GetCategoryByName(ctx, name)
	if err != nil || c.Description == "" {
		return name
	}
	desc := c.Description
	if _, after, ok := strings.Cut(desc, ": "); ok && len(after) < 60 {
		desc = after
	}
	return desc + " (" + name + ")"
}
