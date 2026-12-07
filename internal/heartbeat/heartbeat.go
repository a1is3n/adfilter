// Package heartbeat, istemcilerin GPO zamanlanmış göreviyle çağırdığı
// SPNEGO doğrulamalı oturum uçlarıdır:
//
//	GET|POST /api/heartbeat  oturumu açar veya tazeler
//	POST     /api/logoff     kullanıcının kendi oturumunu kapatır
//
// İstemci IP'si bağlantının kaynak adresidir (güvenilir proxy yoksa
// X-Forwarded-For'a bakılmaz); kullanıcı adı yalnızca Kerberos biletinden
// alınır. Oturum kaynağı şimdilik yalnızca heartbeat'tir; DC güvenlik olayı
// 4768 gibi başka kaynaklar aynı Sessions arayüzünü farklı "source" değeriyle
// kullanabilir.
package heartbeat

import (
	"context"
	"errors"
	"fmt"
	"github.com/a1is3n/adfilter/internal/ratelimit"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/identity"
	"github.com/a1is3n/adfilter/internal/krb"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/trace"
)

// Source oturum tablosundaki kaynak değeridir.
const Source = "heartbeat"

// Authenticator SPNEGO doğrulayıcısıdır (krb.Acceptor).
type Authenticator interface {
	Authenticate(r *http.Request, client netip.Addr) (krb.Principal, error)
}

// Identities kullanıcı kimliği çözümleyicisidir (identity.Resolver).
type Identities interface {
	Lookup(ctx context.Context, username string) (identity.Identity, error)
}

// Sessions oturum deposudur (store.Store).
type Sessions interface {
	UpsertSession(ctx context.Context, s policy.Session, source string) (changed bool, err error)
	DeleteOwnSession(ctx context.Context, ip netip.Addr, username, userSID, source string) error
}

// Policies bir IP ve (opsiyonel) oturum için uygulanacak politikayı DNS
// düğümleriyle aynı çözümleyiciyle hesaplar.
type Policies interface {
	Effective(ctx context.Context, ip netip.Addr, sess *policy.Session) (policy.Decision, string, error)
}

// Toucher last_seen güncellemelerini DNS düğümlerine yayar (stream.Hub).
type Toucher interface {
	PublishTouches(ctx context.Context, ts []state.Touch) error
}

// Config uç ayarlarıdır.
type Config struct {
	TrustedProxies []netip.Prefix
	RateLimit      int           // IP başına dakikadaki istek sınırı (varsayılan 30)
	FailureLimit   int           // FailureWindow içinde izin verilen başarısız Kerberos denemesi (varsayılan 5)
	FailureWindow  time.Duration // varsayılan 10 dk
	TouchInterval  time.Duration // last_seen yayın aralığı (varsayılan 15 sn)
	LookupTimeout  time.Duration // dizin sorgusu için bekleme sınırı (varsayılan 3 sn)
	// WorkTimeout kimlik doğrulandıktan sonraki işlerin (kimlik, politika,
	// oturum kaydı) üst sınırıdır. Bu işler istemci bağlantısından bağımsızdır:
	// istemci beklemeden ayrılsa da tamamlanır (varsayılan 30 sn).
	WorkTimeout time.Duration
	// SlowLog bu süreyi aşan istekler aşama süreleriyle loglanır (varsayılan 2 sn).
	SlowLog time.Duration
}

// Handler heartbeat ve logoff uçlarıdır.
type Handler struct {
	cfg      Config
	auth     Authenticator
	ids      Identities
	sessions Sessions
	policies Policies
	toucher  Toucher
	log      *slog.Logger
	now      func() time.Time

	rate     *ratelimit.Limiter
	failures *ratelimit.Limiter

	tmu     sync.Mutex
	touches map[netip.Addr]time.Time

	mResults  *prometheus.CounterVec
	mFailures *prometheus.CounterVec
	mDuration *prometheus.HistogramVec
}

// New uçları oluşturur. auth nil ise Kerberos yapılandırılmamıştır ve uçlar
// 503 döner. reg nil olabilir.
func New(cfg Config, auth Authenticator, ids Identities, sessions Sessions, policies Policies, toucher Toucher,
	log *slog.Logger, reg prometheus.Registerer) *Handler {
	if cfg.RateLimit <= 0 {
		cfg.RateLimit = 30
	}
	if cfg.FailureLimit <= 0 {
		cfg.FailureLimit = 5
	}
	if cfg.FailureWindow <= 0 {
		cfg.FailureWindow = 10 * time.Minute
	}
	if cfg.TouchInterval <= 0 {
		cfg.TouchInterval = 15 * time.Second
	}
	if cfg.LookupTimeout <= 0 {
		cfg.LookupTimeout = 3 * time.Second
	}
	if cfg.WorkTimeout <= 0 {
		cfg.WorkTimeout = 30 * time.Second
	}
	if cfg.SlowLog <= 0 {
		cfg.SlowLog = 2 * time.Second
	}
	h := &Handler{cfg: cfg, auth: auth, ids: ids, sessions: sessions, policies: policies, toucher: toucher,
		log: log, now: time.Now,
		rate:     ratelimit.New(cfg.RateLimit, time.Minute),
		failures: ratelimit.New(cfg.FailureLimit, cfg.FailureWindow),
		touches:  map[netip.Addr]time.Time{},
		mResults: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "adfilter_heartbeat_requests_total",
			Help: "Heartbeat/logoff istekleri; result: ok, shared, logoff, challenge, auth_failed, auth_blocked, rate_limited, machine, forbidden, not_found, error."},
			[]string{"endpoint", "result"}),
		mFailures: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "adfilter_heartbeat_auth_failures_total",
			Help: "Başarısız Kerberos doğrulamaları; reason: malformed, not_kerberos, decrypt, skew, replay, expired, realm, invalid."},
			[]string{"reason"}),
		mDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "adfilter_heartbeat_duration_seconds",
			Help:    "Heartbeat/logoff aşama süreleri; stage: auth, lookup, policy, save, total.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2, 5, 10, 30}},
			[]string{"endpoint", "stage"}),
	}
	if reg != nil {
		reg.MustRegister(h.mResults, h.mFailures, h.mDuration)
	}
	return h
}

// Register uçları mux'a ekler.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/heartbeat", h.heartbeat)
	mux.HandleFunc("POST /api/heartbeat", h.heartbeat)
	mux.HandleFunc("POST /api/logoff", h.logoff)
}

// Run last_seen yayınını ve sınırlayıcı temizliğini ctx bitene kadar yürütür.
func (h *Handler) Run(ctx context.Context) {
	t := time.NewTicker(h.cfg.TouchInterval)
	defer t.Stop()
	gc := time.NewTicker(time.Minute)
	defer gc.Stop()
	for {
		select {
		case <-ctx.Done():
			h.flush(context.Background())
			return
		case <-t.C:
			h.flush(ctx)
		case now := <-gc.C:
			h.rate.GC(now)
			h.failures.GC(now)
		}
	}
}

func (h *Handler) flush(ctx context.Context) {
	h.tmu.Lock()
	if len(h.touches) == 0 {
		h.tmu.Unlock()
		return
	}
	ts := make([]state.Touch, 0, len(h.touches))
	for ip, t := range h.touches {
		ts = append(ts, state.Touch{IP: ip, LastSeen: t})
	}
	clear(h.touches)
	h.tmu.Unlock()
	if err := h.toucher.PublishTouches(ctx, ts); err != nil {
		h.log.Warn("oturum tazelemeleri düğümlere yayınlanamadı", "count", len(ts), "err", err)
	}
}

func (h *Handler) touch(ip netip.Addr, t time.Time) {
	h.tmu.Lock()
	h.touches[ip] = t
	h.tmu.Unlock()
}

func (h *Handler) reply(w http.ResponseWriter, endpoint, result string, code int, msg string) {
	h.mResults.WithLabelValues(endpoint, result).Inc()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintln(w, msg)
}

// authenticate ortak ön adımlardır: tarayıcıdan gelen çapraz site istekleri,
// istek sınırı, başarısız deneme engeli ve Kerberos doğrulaması. ok=false ise
// cevap yazılmıştır.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, endpoint string) (netip.Addr, krb.Principal, bool) {
	// Tarayıcılar intranet adreslerine Negotiate'i kendiliğinden gönderir; başka
	// bir sitenin kullanıcı adına istek tetiklemesini engelle. curl bu
	// başlıkları göndermez.
	if r.Header.Get("Origin") != "" || (r.Header.Get("Sec-Fetch-Site") != "" && r.Header.Get("Sec-Fetch-Site") != "none") {
		h.reply(w, endpoint, "forbidden", http.StatusForbidden, "tarayıcı istekleri kabul edilmez")
		return netip.Addr{}, krb.Principal{}, false
	}
	ip, ok := ClientIP(r, h.cfg.TrustedProxies)
	if !ok {
		h.reply(w, endpoint, "error", http.StatusBadRequest, "istemci adresi belirlenemedi")
		return ip, krb.Principal{}, false
	}
	now := h.now()
	if !h.rate.Allow(ip, now) {
		w.Header().Set("Retry-After", strconv.Itoa(int(h.rate.RetryAfter().Seconds()+1)))
		h.reply(w, endpoint, "rate_limited", http.StatusTooManyRequests, "çok fazla istek")
		return ip, krb.Principal{}, false
	}
	if h.auth == nil {
		h.reply(w, endpoint, "error", http.StatusServiceUnavailable, "Kerberos yapılandırılmamış")
		return ip, krb.Principal{}, false
	}
	if h.failures.Exhausted(ip, now) {
		w.Header().Set("Retry-After", strconv.Itoa(int(h.failures.RetryAfter().Seconds()+1)))
		h.reply(w, endpoint, "auth_blocked", http.StatusTooManyRequests, "çok sayıda başarısız kimlik doğrulama denemesi")
		return ip, krb.Principal{}, false
	}
	t0 := time.Now()
	p, err := h.auth.Authenticate(r, ip)
	trace.Since(r.Context(), "auth", t0)
	if errors.Is(err, krb.ErrNoToken) {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		h.reply(w, endpoint, "challenge", http.StatusUnauthorized, "kimlik doğrulama gerekli")
		return ip, krb.Principal{}, false
	}
	if err != nil {
		reason := "invalid"
		var ae *krb.AuthError
		if errors.As(err, &ae) {
			reason = ae.Reason
		}
		h.mFailures.WithLabelValues(reason).Inc()
		blocked := !h.failures.Allow(ip, now) || h.failures.Exhausted(ip, now)
		h.log.Warn("Kerberos doğrulaması başarısız", "event", "kerberos_failed", "endpoint", endpoint, "ip", ip, "reason", reason, "err", err,
			"blocked", blocked)
		if blocked {
			h.log.Warn("IP başarısız kimlik doğrulama sınırını aştı; geçici olarak engellendi", "event", "kerberos_rate_limited", "ip", ip,
				"limit", h.cfg.FailureLimit, "window", h.cfg.FailureWindow)
		}
		h.reply(w, endpoint, "auth_failed", http.StatusUnauthorized, "kimlik doğrulanamadı")
		return ip, krb.Principal{}, false
	}
	if p.Machine() {
		h.log.Debug("makine hesabı reddedildi", "endpoint", endpoint, "ip", ip, "principal", p.String())
		h.reply(w, endpoint, "machine", http.StatusForbidden,
			"makine hesapları kabul edilmez; görev kullanıcı bağlamında çalışmalı")
		return ip, krb.Principal{}, false
	}
	return ip, p, true
}

func (h *Handler) lookup(ctx context.Context, user string) (identity.Identity, error) {
	defer trace.Since(ctx, "lookup", time.Now())
	ctx, cancel := context.WithTimeout(ctx, h.cfg.LookupTimeout)
	defer cancel()
	return h.ids.Lookup(ctx, user)
}

// begin isteğe aşama ölçümü ekler. Dönen fonksiyon süreleri metriğe yazar ve
// yavaş istekleri loglar.
func (h *Handler) begin(r *http.Request, endpoint string) (*http.Request, func(ip netip.Addr, user string)) {
	start := time.Now()
	ctx, tr := trace.New(r.Context())
	return r.WithContext(ctx), func(ip netip.Addr, user string) {
		total := time.Since(start)
		for _, st := range []string{"auth", "lookup", "policy", "save"} {
			if d := tr.Get(st); d > 0 {
				h.mDuration.WithLabelValues(endpoint, st).Observe(d.Seconds())
			}
		}
		h.mDuration.WithLabelValues(endpoint, "total").Observe(total.Seconds())
		gone := r.Context().Err() != nil
		if total >= h.cfg.SlowLog || gone {
			h.log.Warn("yavaş heartbeat", "event", "heartbeat_slow", "endpoint", endpoint, "ip", ip, "user", user,
				"duration", total.Round(time.Millisecond), "stages", tr.String(), "client_gone", gone)
		}
	}
}

// work kimlik doğrulandıktan sonraki işlerin context'idir: istemci
// bağlantısı kapansa da iptal edilmez (aşama ölçümü korunur), kendi zaman
// aşımı vardır. Böylece cevabı beklemeden ayrılan istemcinin oturumu yine de
// kaydedilir.
func (h *Handler) work(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), h.cfg.WorkTimeout)
}

func (h *Handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	const ep = "heartbeat"
	r, done := h.begin(r, ep)
	ip, p, ok := h.authenticate(w, r, ep)
	if !ok {
		return
	}
	user := p.User
	defer func() { done(ip, user) }()
	ctx, cancel := h.work(r)
	defer cancel()
	id, err := h.lookup(ctx, p.User)
	if errors.Is(err, identity.ErrUnknownUser) || errors.Is(err, identity.ErrDisabled) {
		h.log.Warn("heartbeat reddedildi", "event", "heartbeat_rejected", "ip", ip, "principal", p.String(), "err", err)
		h.reply(w, ep, "forbidden", http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		h.log.Error("kimlik çözülemedi", "ip", ip, "principal", p.String(), "err", err)
		h.reply(w, ep, "error", http.StatusServiceUnavailable, "kimlik çözülemedi")
		return
	}
	user = id.Username
	now := h.now()
	sess := policy.Session{IP: ip, Username: id.Username, UserSID: id.SID, Groups: id.Groups, LastSeen: now}
	t0 := time.Now()
	d, name, err := h.policies.Effective(ctx, ip, &sess)
	trace.Since(ctx, "policy", t0)
	if err != nil {
		h.log.Error("politika hesaplanamadı", "ip", ip, "err", err)
		h.reply(w, ep, "error", http.StatusInternalServerError, "iç hata")
		return
	}
	if d.Shared {
		h.log.Debug("çok kullanıcılı IP; oturum kaydedilmedi", "ip", ip, "user", id.Username)
		h.reply(w, ep, "shared", http.StatusOK, fmt.Sprintf("ok %s %s %s (çok kullanıcılı IP: oturum kaydedilmedi)", id.Username, ip, name))
		return
	}
	t0 = time.Now()
	changed, err := h.sessions.UpsertSession(ctx, sess, Source)
	trace.Since(ctx, "save", t0)
	if err != nil {
		h.log.Error("oturum kaydedilemedi", "ip", ip, "user", id.Username, "err", err)
		h.reply(w, ep, "error", http.StatusInternalServerError, "oturum kaydedilemedi")
		return
	}
	if changed {
		h.log.Info("oturum açıldı veya değişti", "event", "session_open", "ip", ip, "user", id.Username, "groups", len(id.Groups),
			"policy", name, "stale_groups", id.Stale, "groups_unknown", id.GroupsUnknown)
	} else {
		h.touch(ip, now)
	}
	h.reply(w, ep, "ok", http.StatusOK, fmt.Sprintf("ok %s %s %s", id.Username, ip, name))
}

func (h *Handler) logoff(w http.ResponseWriter, r *http.Request) {
	const ep = "logoff"
	r, done := h.begin(r, ep)
	ip, p, ok := h.authenticate(w, r, ep)
	if !ok {
		return
	}
	// Sahiplik SID ile denetlenir; kimlik çözülemezse kullanıcı adına düşülür.
	user, sid := p.User, ""
	defer func() { done(ip, user) }()
	ctx, cancel := h.work(r)
	defer cancel()
	if id, err := h.lookup(ctx, p.User); err == nil {
		user, sid = id.Username, id.SID
	}
	t0 := time.Now()
	err := h.sessions.DeleteOwnSession(ctx, ip, user, sid, Source)
	trace.Since(ctx, "save", t0)
	switch {
	case errors.Is(err, store.ErrNotFound):
		h.reply(w, ep, "not_found", http.StatusNotFound, "bu IP'de oturum yok")
	case errors.Is(err, store.ErrNotOwner):
		h.log.Warn("başka kullanıcının oturumunu kapatma girişimi", "event", "logoff_denied", "ip", ip, "principal", p.String())
		h.reply(w, ep, "forbidden", http.StatusForbidden, err.Error())
	case err != nil:
		h.log.Error("oturum kapatılamadı", "ip", ip, "user", user, "err", err)
		h.reply(w, ep, "error", http.StatusInternalServerError, "oturum kapatılamadı")
	default:
		h.tmu.Lock()
		delete(h.touches, ip)
		h.tmu.Unlock()
		h.log.Info("oturum kapatıldı (logoff)", "event", "session_close", "ip", ip, "user", user)
		h.reply(w, ep, "logoff", http.StatusOK, fmt.Sprintf("ok logoff %s %s", user, ip))
	}
}
