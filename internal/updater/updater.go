// Package updater, blocklist kaynaklarını (UT1, Hagezi, URL) periyodik
// indirir, kanonik listeye çevirir ve kategorinin listesi olarak uygular.
//
//   - Her kaynağın kendi aralığı vardır (varsayılan genel listeler 24 saat,
//     Hagezi TIF 6 saat). Başarısız denemeden sonra en geç 30 dk'da bir
//     yeniden denenir. Değişmeyen liste ETag/Last-Modified ile yeniden
//     indirilmez.
//   - Boş veya bozuk liste reddedilir; eski liste kalır (log + metrik).
//   - Domain sayısı öncekinin yarısından aza düşerse liste uygulanmaz,
//     "onay bekliyor" durumuna geçer; panelden "yine de uygula" ile
//     uygulanabilir (audit'e yazılır).
//   - Bir kategorinin liste dosyası blob deposunda yoksa (kayıp) kaynak
//     hemen ve koşulsuz yeniden indirilir.
package updater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/store"
)

// Actor güncelleyicinin audit kayıtlarındaki adıdır.
var Actor = store.Actor{Name: "güncelleyici"}

// Config ayarlardır.
type Config struct {
	Proxy string // boş => ortam değişkenleri (HTTPS_PROXY), o da yoksa doğrudan
	// AllowInsecure http:// kaynaklara ve özel/yerel ağ adreslerine (RFC 1918,
	// loopback, link-local) çözülen adreslere izin verir; iç liste aynası için.
	// Kapalıyken (varsayılan) güncelleyici yalnızca https:// ile internetteki
	// adreslere gider: panelde kaynak adresi girebilen bir yönetici API
	// konteynerinden iç servislere istek yaptıramaz (SSRF). Proxy kullanılıyorsa
	// hedef adres denetimi proxy'ye kalır.
	AllowInsecure bool
	Timeout       time.Duration // indirme başına; varsayılan 10 dk
	MaxBytes      int64         // açılmış liste üst sınırı; varsayılan 1 GiB
	Tick          time.Duration // zamanlama denetimi; varsayılan 1 dk
	UserAgent     string
	// ErrorRetry başarısız denemeden sonra en fazla bu kadar beklenir
	// (aralık daha kısaysa aralık); varsayılan 30 dk.
	ErrorRetry time.Duration
}

// Store güncelleyicinin kullandığı depo işlemleridir (*store.Store).
type Store interface {
	ListSources(ctx context.Context) ([]store.Source, error)
	GetSource(ctx context.Context, id uint32) (*store.Source, error)
	RecordSourceAttempt(ctx context.Context, id uint32, at store.SourceAttempt) error
	SetCategoryList(ctx context.Context, a store.Actor, id uint32, sha string, count int) (*store.Category, error)
	RecordAudit(ctx context.Context, a store.Actor, action, entity, key string, data any) error
}

// Sonuçlar (metrik etiketi).
const (
	ResultUpdated     = "updated"      // yeni liste uygulandı
	ResultUnchanged   = "unchanged"    // indirildi, içerik aynı
	ResultNotModified = "not_modified" // sunucu 304 döndü
	ResultPending     = "pending"      // %50'den fazla düşüş: onay bekliyor
	ResultRejected    = "rejected"     // boş veya bozuk liste
	ResultError       = "error"        // indirme hatası
)

// Updater kaynakları günceller.
type Updater struct {
	cfg   Config
	store Store
	blobs *blob.Store
	http  *http.Client
	log   *slog.Logger
	now   func() time.Time
	wake  chan struct{}
	runMu sync.Mutex // aynı anda tek güncelleme

	mUpdates     *prometheus.CounterVec
	mDomains     *prometheus.GaugeVec
	mLastSuccess *prometheus.GaugeVec
	mPending     *prometheus.GaugeVec
}

// New güncelleyiciyi oluşturur.
func New(cfg Config, st Store, blobs *blob.Store, log *slog.Logger, reg prometheus.Registerer) (*Updater, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Minute
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 1 << 30
	}
	if cfg.Tick <= 0 {
		cfg.Tick = time.Minute
	}
	if cfg.ErrorRetry <= 0 {
		cfg.ErrorRetry = 30 * time.Minute
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "adfilter-updater/1.0"
	}
	proxy := envProxy
	if cfg.Proxy != "" {
		u, err := url.Parse(cfg.Proxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("güncelleyici proxy adresi %q geçersiz (http://host:port)", cfg.Proxy)
		}
		proxy = http.ProxyURL(u)
	}
	guard := newDialGuard(cfg.AllowInsecure)
	tr := &http.Transport{Proxy: guard.wrapProxy(proxy), DialContext: guard.DialContext, TLSHandshakeTimeout: 30 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true}
	client := &http.Client{Transport: tr, Timeout: cfg.Timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("çok fazla yönlendirme")
		}
		if req.URL.Scheme != "https" && !cfg.AllowInsecure {
			return fmt.Errorf("yönlendirme %s güvensiz (https değil)", req.URL.Redacted())
		}
		return nil
	}}
	u := &Updater{cfg: cfg, store: st, blobs: blobs, log: log, now: time.Now, wake: make(chan struct{}, 1),
		http: client,
		mUpdates: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "adfilter_list_updates_total",
			Help: "Blocklist güncelleme denemeleri; result: updated, unchanged, not_modified, pending, rejected, error."},
			[]string{"category", "result"}),
		mDomains: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "adfilter_list_domains",
			Help: "Kategorinin uygulanan listesindeki domain sayısı."}, []string{"category"}),
		mLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "adfilter_list_last_success_timestamp_seconds",
			Help: "Kaynağın son başarılı güncelleme denetiminin zamanı (Unix)."}, []string{"category"}),
		mPending: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "adfilter_list_pending",
			Help: "1: güncelleme domain sayısındaki büyük düşüş nedeniyle onay bekliyor."}, []string{"category"}),
	}
	if reg != nil {
		reg.MustRegister(u.mUpdates, u.mDomains, u.mLastSuccess, u.mPending)
	}
	return u, nil
}

// Trigger bekleyen bir yenileme isteğini hemen işletir.
func (u *Updater) Trigger() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

// Run ctx bitene kadar zamanı gelen kaynakları günceller.
func (u *Updater) Run(ctx context.Context) {
	t := time.NewTicker(u.cfg.Tick)
	defer t.Stop()
	for {
		u.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-u.wake:
		}
	}
}

// RunOnce zamanı gelen tüm kaynakları sırayla günceller (bellek: büyük
// listeler aynı anda açılmaz).
func (u *Updater) RunOnce(ctx context.Context) {
	u.runMu.Lock()
	defer u.runMu.Unlock()
	srcs, err := u.store.ListSources(ctx)
	if err != nil {
		u.log.Warn("kaynaklar okunamadı", "err", err)
		return
	}
	for _, s := range srcs {
		if ctx.Err() != nil {
			return
		}
		u.observe(s)
		missing := s.SHA256 != "" && !u.blobs.Has(s.SHA256)
		if !s.Enabled || (!missing && !u.due(s)) {
			continue
		}
		if missing {
			u.log.Warn("kategori listesi dosyası kayıp; kaynaktan yeniden indiriliyor", "category", s.Category, "sha256", s.SHA256)
		}
		u.update(ctx, s, missing)
	}
}

func (u *Updater) due(s store.Source) bool {
	if s.LastAttemptAt == nil {
		return true
	}
	wait := s.Interval()
	if s.Status == "error" {
		wait = min(wait, u.cfg.ErrorRetry)
	}
	return !u.now().Before(s.LastAttemptAt.Add(wait))
}

func (u *Updater) observe(s store.Source) {
	u.mDomains.WithLabelValues(s.Category).Set(float64(s.DomainCount))
	if s.LastSuccessAt != nil {
		u.mLastSuccess.WithLabelValues(s.Category).Set(float64(s.LastSuccessAt.Unix()))
	}
	p := 0.0
	if s.Status == "pending" {
		p = 1
	}
	u.mPending.WithLabelValues(s.Category).Set(p)
}

// update tek bir kaynağı indirir ve sonucunu kaydeder. force koşullu isteği
// devre dışı bırakır (liste dosyası kayıpsa).
func (u *Updater) update(ctx context.Context, s store.Source, force bool) {
	at := store.SourceAttempt{At: u.now(), ETag: s.ETag, LastModified: s.LastModified,
		PendingSHA: s.PendingSHA, PendingCount: s.PendingCount, PendingWhy: s.PendingReason}
	result, err := u.fetchAndApply(ctx, s, force, &at)
	log := u.log.With("category", s.Category, "url", redactURL(s.URL))
	switch result {
	case ResultUpdated:
		log.Info("liste güncellendi", "event", "list_updated", "domains", at.PendingCount)
	case ResultUnchanged, ResultNotModified:
		log.Debug("liste değişmedi", "result", result)
	case ResultPending:
		log.Warn("liste uygulanmadı: domain sayısı yarıdan fazla düştü; panelden onay bekliyor", "event", "list_pending",
			"current", s.DomainCount, "new", at.PendingCount)
	default:
		log.Warn("liste güncellenemedi; önceki liste kullanılmaya devam ediyor", "event", "list_update_failed", "result", result, "err", err)
	}
	if result != ResultPending {
		// Pending bilgisi yalnızca yeni bir düşüşte veya başarılı uygulamada değişir.
		if result == ResultUpdated || result == ResultUnchanged {
			at.PendingSHA, at.PendingCount, at.PendingWhy = "", 0, ""
		}
	}
	if err := u.store.RecordSourceAttempt(context.WithoutCancel(ctx), s.ID, at); err != nil {
		log.Error("güncelleme sonucu kaydedilemedi", "err", err)
	}
	u.mUpdates.WithLabelValues(s.Category, result).Inc()
	if cur, err := u.store.GetSource(ctx, s.ID); err == nil {
		u.observe(*cur)
	}
}

// fetchAndApply sonucu ve (hatada) nedeni döner; at'ı doldurur.
func (u *Updater) fetchAndApply(ctx context.Context, s store.Source, force bool, at *store.SourceAttempt) (string, error) {
	fail := func(result string, err error) (string, error) {
		at.Status, at.Error = "error", err.Error()
		if s.Status == "pending" {
			at.Status = "pending" // bekleyen onay kalır
		}
		return result, err
	}
	if !u.cfg.AllowInsecure && !strings.HasPrefix(s.URL, "https://") {
		return fail(ResultError, errors.New("http:// kaynaklar kapalı (updater.allow_insecure ile açılır)"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return fail(ResultError, err)
	}
	req.Header.Set("User-Agent", u.cfg.UserAgent)
	if !force && s.SHA256 != "" {
		if s.ETag != "" {
			req.Header.Set("If-None-Match", s.ETag)
		}
		if s.LastModified != "" {
			req.Header.Set("If-Modified-Since", s.LastModified)
		}
	}
	res, err := u.http.Do(req)
	if err != nil {
		return fail(ResultError, err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotModified && s.SHA256 != "":
		at.Status, at.Success = keepPending(s, "ok"), true
		return ResultNotModified, nil
	case res.StatusCode != http.StatusOK:
		return fail(ResultError, fmt.Errorf("HTTP %s", res.Status))
	}
	body, err := listReader(s, res)
	if err != nil {
		return fail(ResultRejected, err)
	}
	domains, err := blob.Canonical(&limitReader{r: body, n: u.cfg.MaxBytes})
	if err != nil {
		return fail(ResultRejected, fmt.Errorf("liste okunamadı: %w", err))
	}
	if len(domains) == 0 {
		return fail(ResultRejected, errors.New("liste boş"))
	}
	sha, n, err := u.blobs.Put(domains)
	domains = nil
	if err != nil {
		return fail(ResultError, fmt.Errorf("liste kaydedilemedi: %w", err))
	}
	newETag, newLM := res.Header.Get("ETag"), res.Header.Get("Last-Modified")
	if s.DomainCount > 0 && n < s.DomainCount/2 && sha != s.SHA256 {
		at.Status, at.Error = "pending", ""
		at.PendingSHA, at.PendingCount = sha, n
		at.PendingWhy = fmt.Sprintf("domain sayısı %d -> %d (%%%d düşüş)", s.DomainCount, n, 100-n*100/s.DomainCount)
		return ResultPending, nil
	}
	cat, err := u.store.SetCategoryList(ctx, Actor, s.CategoryID, sha, n)
	if err != nil {
		return fail(ResultError, fmt.Errorf("liste uygulanamadı: %w", err))
	}
	at.Status, at.Success, at.Error = "ok", true, ""
	at.ETag, at.LastModified = newETag, newLM
	at.PendingCount = n // log için; update() temizler
	if sha == s.SHA256 && cat.SHA256 == sha {
		return ResultUnchanged, nil
	}
	return ResultUpdated, nil
}

func keepPending(s store.Source, status string) string {
	if s.Status == "pending" {
		return "pending"
	}
	return status
}

// listReader cevap gövdesinden domain listesini çıkarır: UT1 için
// tar.gz içindeki "<kategori>/domains", .gz adresler için gzip, diğerleri düz.
func listReader(s store.Source, res *http.Response) (io.Reader, error) {
	gz := strings.HasSuffix(strings.ToLower(res.Request.URL.Path), ".gz") ||
		strings.Contains(res.Header.Get("Content-Type"), "gzip")
	if s.Kind == store.SourceUT1 || strings.HasSuffix(strings.ToLower(res.Request.URL.Path), ".tar.gz") {
		zr, err := gzip.NewReader(res.Body)
		if err != nil {
			return nil, fmt.Errorf("gzip değil: %w", err)
		}
		tr := tar.NewReader(zr)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return nil, errors.New("arşivde domains dosyası yok")
			}
			if err != nil {
				return nil, fmt.Errorf("tar okunamadı: %w", err)
			}
			if h.Typeflag == tar.TypeReg && (h.Name == "domains" || strings.HasSuffix(h.Name, "/domains")) {
				return tr, nil
			}
		}
	}
	if gz {
		zr, err := gzip.NewReader(res.Body)
		if err != nil {
			return nil, fmt.Errorf("gzip değil: %w", err)
		}
		return zr, nil
	}
	return res.Body, nil
}

// limitReader n bayttan fazlasında hata döner (sessizce kesmez).
type limitReader struct {
	r io.Reader
	n int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, fmt.Errorf("liste üst sınırı aşıldı")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n <= 0 && err == nil {
		// Sınıra tam denk gelen liste: devamı var mı?
		var b [1]byte
		if m, _ := l.r.Read(b[:]); m > 0 {
			return n, fmt.Errorf("liste üst sınırı aşıldı")
		}
	}
	return n, err
}

// ErrNotPending onay bekleyen güncelleme yoksa döner.
var ErrNotPending = errors.New("onay bekleyen güncelleme yok")

// Approve onay bekleyen listeyi uygular ("yine de uygula"); audit'e yazılır.
func (u *Updater) Approve(ctx context.Context, a store.Actor, id uint32) (*store.Source, error) {
	u.runMu.Lock()
	defer u.runMu.Unlock()
	s, err := u.store.GetSource(ctx, id)
	if err != nil {
		return nil, err
	}
	if s.Status != "pending" || s.PendingSHA == "" {
		return nil, ErrNotPending
	}
	if !u.blobs.Has(s.PendingSHA) {
		return nil, errors.New("bekleyen liste dosyası bulunamadı; kaynağı yeniden güncelleyin")
	}
	if _, err := u.store.SetCategoryList(ctx, a, s.CategoryID, s.PendingSHA, s.PendingCount); err != nil {
		return nil, err
	}
	if err := u.store.RecordAudit(ctx, a, "approve_list", store.EntitySource, fmt.Sprint(id), map[string]any{
		"category": s.Category, "previous_count": s.DomainCount, "new_count": s.PendingCount, "reason": s.PendingReason}); err != nil {
		return nil, err
	}
	now := u.now()
	if err := u.store.RecordSourceAttempt(ctx, id, store.SourceAttempt{At: now, Status: "ok", Success: true,
		ETag: s.ETag, LastModified: s.LastModified}); err != nil {
		return nil, err
	}
	u.log.Info("bekleyen liste elle onaylanıp uygulandı", "event", "list_approved", "category", s.Category, "by", a.Name,
		"previous", s.DomainCount, "new", s.PendingCount)
	cur, err := u.store.GetSource(ctx, id)
	if err == nil {
		u.observe(*cur)
	}
	return cur, err
}

// envProxy ortam değişkenlerinden (HTTPS_PROXY, NO_PROXY ...) proxy seçer;
// testlerde değiştirilir.
var envProxy = http.ProxyFromEnvironment

// dialGuard güncelleyicinin bağlantılarını denetler: proxy'ye giden bağlantı
// serbesttir (proxy özel ağda olabilir), doğrudan giden her bağlantının
// çözülmüş adresi internet adresi olmalıdır. Karar bağlantı başınadır: ortamda
// proxy tanımlı olsa da loopback ve NO_PROXY hedefleri doğrudan gider ve
// denetlenir.
type dialGuard struct {
	direct  *net.Dialer // Control ile denetlenen
	toProxy *net.Dialer
	mu      sync.Mutex
	proxies map[string]bool // proxy'lerin host:port adresleri
}

func newDialGuard(allowInsecure bool) *dialGuard {
	g := &dialGuard{direct: &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second},
		toProxy: &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}, proxies: map[string]bool{}}
	if !allowInsecure {
		// Control çözülmüş adresle çağrılır: DNS yeniden bağlama (rebinding) ile
		// de iç adrese gidilemez.
		g.direct.Control = func(network, address string, _ syscall.RawConn) error { return checkPublic(address) }
	}
	return g
}

// wrapProxy istek için seçilen proxy'nin adresini kaydeder.
func (g *dialGuard) wrapProxy(p func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		u, err := p(req)
		if err == nil && u != nil {
			g.allowProxy(u)
		}
		return u, err
	}
}

func (g *dialGuard) allowProxy(u *url.URL) {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
	}
	g.mu.Lock()
	g.proxies[net.JoinHostPort(strings.ToLower(u.Hostname()), port)] = true
	g.mu.Unlock()
}

func (g *dialGuard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	key := addr
	if h, p, err := net.SplitHostPort(addr); err == nil {
		key = net.JoinHostPort(strings.ToLower(h), p)
	}
	g.mu.Lock()
	isProxy := g.proxies[key]
	g.mu.Unlock()
	if isProxy {
		return g.toProxy.DialContext(ctx, network, addr)
	}
	return g.direct.DialContext(ctx, network, addr)
}

// redactURL eski kayıtlarda kalmış olabilecek kullanıcı:parola bölümünü loga yazmaz.
func redactURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Redacted()
	}
	return raw
}

// checkPublic bağlanılacak ip:port adresinin internet adresi olduğunu doğrular.
func checkPublic(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("güncelleyici: adres %q çözümlenemedi", address)
	}
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("güncelleyici: %s özel/yerel ağ adresi; iç kaynaklar için updater.allow_insecure gerekir", ip)
	}
	return nil
}
