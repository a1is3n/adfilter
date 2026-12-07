// Package webauth, web arayüzünün kimlik doğrulamasıdır:
//
//   - Kerberos SSO (GET /api/auth/sso): tarayıcı Intranet bölgesindeyse
//     Windows oturumunun biletini SPNEGO ile gönderir (heartbeat ile aynı
//     keytab ve HTTP/<filtre FQDN> SPN'i). Başarısızsa arayüz forma düşer.
//   - Form (POST /api/auth/login): parola LDAPS üzerinden simple bind ile
//     doğrulanır. Kaba kuvvet denemeleri AD hesaplarını kilitlemesin diye
//     bind'dan önce kullanıcının AD'deki hatalı parola sayacı ve kilitleme
//     eşiğine bakılır; ayrıca kullanıcı ve IP başına başarısız giriş sınırı vardır.
//
// Yetkiler kullanıcının AD gruplarından (SID ile) ayarlardaki rol eşlemesine
// göre hesaplanır; bir kullanıcı birden fazla rol grubundaysa birleşir.
// Oturum PostgreSQL'de tutulur (çerezdeki kimliğin yalnızca özeti): 8 saat
// mutlak, 30 dk hareketsizlik. Gruplar grup cache süresinde bir yeniden
// denetlenir; rol grubundan çıkarılan kullanıcının oturumu düşer.
package webauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/heartbeat"
	"github.com/a1is3n/adfilter/internal/identity"
	"github.com/a1is3n/adfilter/internal/krb"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

// CookieName oturum çerezidir. __Host- öneki: yalnızca Secure, Path=/ ve
// Domain'siz ayarlanabilir (alt alan adlarından ezilemez).
const CookieName = "__Host-adfilter_session"

// CSRFHeader durum değiştiren isteklerde beklenen başlıktır.
const CSRFHeader = "X-CSRF-Token"

// ErrNoSession geçerli bir web oturumu olmadığını belirtir.
var ErrNoSession = errors.New("oturum yok veya süresi dolmuş")

// Directory form girişi için dizindir (*addir.Dir).
type Directory interface {
	LoginInfo(ctx context.Context, username string) (addir.LoginInfo, error)
	Bind(ctx context.Context, dn, password string) error
}

// Identities kullanıcı SID'i ve gruplarıdır (*identity.Resolver).
type Identities interface {
	Fresh(ctx context.Context, username string) (identity.Identity, error)
}

// Authenticator SPNEGO doğrulamasıdır (*krb.Acceptor).
type Authenticator interface {
	Authenticate(r *http.Request, clientIP netip.Addr) (krb.Principal, error)
}

// Store oturum ve audit deposudur (*store.Store).
type Store interface {
	CreateWebSession(ctx context.Context, ws store.WebSession) error
	GetWebSession(ctx context.Context, idHash []byte) (store.WebSession, error)
	TouchWebSession(ctx context.Context, idHash []byte, t time.Time) error
	RecheckWebSession(ctx context.Context, idHash []byte, perms []string, display string, t time.Time) error
	DeleteWebSession(ctx context.Context, idHash []byte) (bool, error)
	RecordAudit(ctx context.Context, a store.Actor, action, entity, key string, data any) error
}

// Config ayarlardır; sıfır değerler varsayılanı kullanır.
type Config struct {
	AbsoluteTTL time.Duration // 8h
	IdleTTL     time.Duration // 30m
	// RecheckInterval grupların yeniden denetlenme aralığıdır (grup cache süresi, 10m).
	RecheckInterval time.Duration
	// MaxUserFailures kullanıcı başına FailureWindow içindeki başarısız form
	// girişi sınırıdır (5). AD kilitleme eşiği tanımlıysa eşiğin altında tutulur.
	MaxUserFailures int
	MaxIPFailures   int           // IP başına (20)
	FailureWindow   time.Duration // 15m
	// AssumedThreshold kullanıcıya okunamayan bir PSO uygulanmışsa varsayılan
	// kilitleme eşiğidir (3).
	AssumedThreshold int
	TrustedProxies   []netip.Prefix
	LookupTimeout    time.Duration // 10s
	// MaxConcurrentLogins aynı anda DC'ye giden form girişi sayısıdır (8);
	// fazlası kısa süre bekler, LookupTimeout içinde sıra gelmezse 503 alır.
	MaxConcurrentLogins int
}

// userLockShards kullanıcı kilidi shard sayısıdır.
const userLockShards = 256

func (c *Config) defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	set(&c.AbsoluteTTL, 8*time.Hour)
	set(&c.IdleTTL, 30*time.Minute)
	set(&c.RecheckInterval, 10*time.Minute)
	set(&c.FailureWindow, 15*time.Minute)
	set(&c.LookupTimeout, 10*time.Second)
	if c.MaxUserFailures <= 0 {
		c.MaxUserFailures = 5
	}
	if c.MaxIPFailures <= 0 {
		c.MaxIPFailures = 20
	}
	if c.AssumedThreshold <= 0 {
		c.AssumedThreshold = 3
	}
	if c.MaxConcurrentLogins <= 0 {
		c.MaxConcurrentLogins = 8
	}
}

// Manager web oturumlarını yönetir.
type Manager struct {
	cfg   Config
	dir   Directory     // nil => form girişi kapalı
	ids   Identities    // nil => web girişi kapalı
	krb   Authenticator // nil => SSO kapalı
	store Store
	roles func(ctx context.Context) (authz.Roles, error)
	log   *slog.Logger
	now   func() time.Time

	userFail *failures
	ipFail   *failures
	krbFail  *failures

	// userLocks aynı hesaba eşzamanlı denemeleri sıraya koyar (sabit sayıda
	// shard: bellek kullanıcı adı sayısıyla büyümez). loginSem aynı anda DC'ye
	// giden form girişi sayısını sınırlar.
	userLocks    [userLockShards]chan struct{}
	locksOnce    sync.Once
	loginSem     chan struct{}
	blockedAudit onceIn

	mLogins *prometheus.CounterVec
}

// New Manager döner. dir/ids/krb nil olabilir (AD yapılandırılmamış).
func New(cfg Config, dir Directory, ids Identities, krbAuth Authenticator, st Store,
	roles func(ctx context.Context) (authz.Roles, error), log *slog.Logger, reg prometheus.Registerer) *Manager {
	cfg.defaults()
	m := &Manager{cfg: cfg, dir: dir, ids: ids, krb: krbAuth, store: st, roles: roles, log: log, now: time.Now,
		userFail: newFailures(cfg.FailureWindow), ipFail: newFailures(cfg.FailureWindow), krbFail: newFailures(10 * time.Minute),
		loginSem: make(chan struct{}, cfg.MaxConcurrentLogins), blockedAudit: onceIn{ttl: blockedAuditTTL},
		mLogins: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "adfilter_web_logins_total",
			Help: "Web arayüzü giriş denemeleri; method: form, sso; result: ok, invalid, forbidden, blocked, locked_guard, error."},
			[]string{"method", "result"}),
	}
	// Arayüz ilk açılışta SSO'yu dener; tarayıcı bileti göndermezse bu
	// başarısızlık değildir.
	if reg != nil {
		reg.MustRegister(m.mLogins)
	}
	return m
}

// Register uçları kaydeder.
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login", m.login)
	mux.HandleFunc("GET /api/auth/sso", m.sso)
	mux.HandleFunc("POST /api/auth/logout", m.logout)
	mux.HandleFunc("GET /api/auth/me", m.me)
}

// Run süresi dolmuş başarısızlık kayıtlarını temizler.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := m.now()
			m.userFail.gc(now)
			m.ipFail.gc(now)
			m.krbFail.gc(now)
		}
	}
}

// ---- yardımcılar ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func hashID(id string) []byte {
	h := sha256.Sum256([]byte(id))
	return h[:]
}

func randToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// SameOrigin tarayıcıdan gelen isteğin aynı siteden olduğunu denetler.
// Sec-Fetch-Site yoksa (eski tarayıcı veya araç) Origin'e bakılır; ikisi de
// yoksa tarayıcı dışı istemci kabul edilir.
func SameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	o := r.Header.Get("Origin")
	return o == "" || o == "https://"+r.Host
}

func (m *Manager) clientIP(r *http.Request) (netip.Addr, bool) {
	return heartbeat.ClientIP(r, m.cfg.TrustedProxies)
}

// maxUsernameLen form girişinde kabul edilen en uzun kullanıcı adıdır
// (UPN en fazla 1024; audit'e yazılan değer sınırlı kalsın).
const maxUsernameLen = 256

// blockedAuditTTL aynı engelin audit'e yeniden yazılmadığı süredir.
const blockedAuditTTL = 10 * time.Minute

// onceIn anahtar başına ttl'de bir kez true döner.
type onceIn struct {
	ttl  time.Duration
	mu   sync.Mutex
	seen map[string]time.Time
}

func (o *onceIn) first(key string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if t, ok := o.seen[key]; ok && now.Sub(t) < o.ttl {
		return false
	}
	if o.seen == nil {
		o.seen = map[string]time.Time{}
	}
	for k, t := range o.seen {
		if now.Sub(t) >= o.ttl {
			delete(o.seen, k)
		}
	}
	o.seen[key] = now
	return true
}

func (m *Manager) audit(r *http.Request, name, action string, data map[string]any) {
	ip, _ := m.clientIP(r)
	if err := m.store.RecordAudit(context.WithoutCancel(r.Context()), store.Actor{Name: name, RemoteAddr: ip.String()},
		action, "web_session", "", data); err != nil {
		m.log.Error("audit kaydı yazılamadı", "action", action, "user", name, "err", err)
	}
}

// ---- oturum ----

// Me oturumun arayüze dönen bilgisidir.
type Me struct {
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Permissions []string  `json:"permissions"`
	CSRFToken   string    `json:"csrf_token"`
	Method      string    `json:"method"`
	ExpiresAt   time.Time `json:"expires_at"`
	IdleTimeout int       `json:"idle_timeout_seconds"`
}

func (m *Manager) meOf(ws store.WebSession) Me {
	return Me{Username: ws.Username, DisplayName: ws.DisplayName, Permissions: ws.Permissions, CSRFToken: ws.CsrfToken,
		Method: ws.Method, ExpiresAt: ws.ExpiresAt, IdleTimeout: int(m.cfg.IdleTTL / time.Second)}
}

// permsFor kimliğin rol yetkilerini hesaplar.
func (m *Manager) permsFor(ctx context.Context, id identity.Identity) (authz.Set, error) {
	roles, err := m.roles(ctx)
	if err != nil {
		return nil, err
	}
	sids := make([]string, 0, len(id.Groups))
	for _, g := range id.Groups {
		sids = append(sids, g.SID)
	}
	return roles.PermsFor(sids), nil
}

// startSession doğrulanmış kullanıcı için oturum açar ve çerezi yazar.
func (m *Manager) startSession(w http.ResponseWriter, r *http.Request, method, display string, id identity.Identity, perms authz.Set) {
	ip, _ := m.clientIP(r)
	now := m.now()
	sid := randToken()
	ws := store.WebSession{IDHash: hashID(sid), Username: id.Username, UserSid: id.SID, DisplayName: display,
		Permissions: perms.List(), Method: method, CsrfToken: randToken(), RemoteAddr: ip.String(),
		UserAgent: truncate(r.UserAgent(), 256), CreatedAt: now, LastSeen: now, CheckedAt: now,
		ExpiresAt: now.Add(m.cfg.AbsoluteTTL)}
	if err := m.store.CreateWebSession(r.Context(), ws); err != nil {
		m.log.Error("web oturumu kaydedilemedi", "user", id.Username, "err", err)
		m.mLogins.WithLabelValues(method, "error").Inc()
		writeErr(w, http.StatusInternalServerError, "oturum açılamadı")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: sid, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Expires: ws.ExpiresAt})
	m.mLogins.WithLabelValues(method, "ok").Inc()
	m.audit(r, id.Username, "login", map[string]any{"method": method, "permissions": ws.Permissions,
		"stale_groups": id.Stale})
	m.log.Info("web girişi", "event", "login", "user", id.Username, "method", method, "ip", ip, "permissions", ws.Permissions)
	writeJSON(w, http.StatusOK, m.meOf(ws))
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// session çerezdeki oturumu doğrular: süreler, periyodik grup denetimi ve
// son etkinlik. Oturum geçersizse silinir ve ErrNoSession döner.
func (m *Manager) session(r *http.Request) (store.WebSession, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return store.WebSession{}, ErrNoSession
	}
	id := hashID(c.Value)
	ws, err := m.store.GetWebSession(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		return ws, ErrNoSession
	}
	if err != nil {
		return ws, err
	}
	now := m.now()
	end := func(reason string) (store.WebSession, error) {
		m.store.DeleteWebSession(context.WithoutCancel(r.Context()), id)
		m.audit(r, ws.Username, "session_end", map[string]any{"reason": reason})
		return store.WebSession{}, ErrNoSession
	}
	switch {
	case !now.Before(ws.ExpiresAt):
		return end("expired")
	case now.Sub(ws.LastSeen) >= m.cfg.IdleTTL:
		return end("idle")
	}
	if now.Sub(ws.CheckedAt) >= m.cfg.RecheckInterval {
		perms, display, reason, err := m.recheck(r.Context(), ws)
		if err != nil {
			return ws, err
		}
		if reason != "" {
			m.log.Warn("web oturumu sonlandırıldı", "event", "web_session_revoked", "user", ws.Username, "reason", reason)
			return end(reason)
		}
		if perms != strings.Join(ws.Permissions, ",") {
			m.audit(r, ws.Username, "permissions_changed", map[string]any{"before": ws.Permissions, "after": strings.Split(perms, ",")})
		}
		ws.Permissions, ws.CheckedAt = strings.Split(perms, ","), now
		if display != "" {
			ws.DisplayName = display
		}
		if err := m.store.RecheckWebSession(r.Context(), id, ws.Permissions, ws.DisplayName, now); err != nil {
			return ws, err
		}
	}
	if now.Sub(ws.LastSeen) >= time.Minute {
		if err := m.store.TouchWebSession(r.Context(), id, now); err != nil {
			return ws, err
		}
		ws.LastSeen = now
	}
	return ws, nil
}

// recheck kullanıcının gruplarını dizinden yeniden okur. reason boş değilse
// oturum sonlandırılmalıdır. Dizine ulaşılamazsa son bilinen gruplar
// kullanılır (identity.Resolver'ın StaleMax kuralı).
func (m *Manager) recheck(ctx context.Context, ws store.WebSession) (perms, display, reason string, err error) {
	if m.ids == nil {
		return "", "", "directory_unavailable", nil
	}
	lctx, cancel := context.WithTimeout(ctx, m.cfg.LookupTimeout)
	defer cancel()
	id, err := m.ids.Fresh(lctx, ws.Username)
	switch {
	case errors.Is(err, identity.ErrUnknownUser):
		return "", "", "user_not_found", nil
	case errors.Is(err, identity.ErrDisabled):
		return "", "", "user_disabled", nil
	case err != nil:
		return "", "", "", err
	}
	if id.SID != ws.UserSid {
		return "", "", "user_sid_changed", nil
	}
	if id.GroupsUnknown {
		return "", "", "groups_unknown", nil
	}
	set, err := m.permsFor(ctx, id)
	if err != nil {
		return "", "", "", err
	}
	if set.Empty() {
		return "", "", "removed_from_role_groups", nil
	}
	return strings.Join(set.List(), ","), "", "", nil
}

// Principal çerezdeki oturumdan istek sahibini döner (API ara katmanı için).
func (m *Manager) Principal(r *http.Request) (*authz.Principal, error) {
	ws, err := m.session(r)
	if err != nil {
		return nil, err
	}
	ip, _ := m.clientIP(r)
	return &authz.Principal{Name: ws.Username, Kind: authz.KindUser, Perms: authz.Parse(ws.Permissions),
		RemoteAddr: ip.String(), CSRF: ws.CsrfToken, SessionID: ws.IDHash}, nil
}

// CheckCSRF durum değiştiren bir istekte CSRF token'ını ve kaynağı denetler.
func CheckCSRF(r *http.Request, p *authz.Principal) bool {
	if !SameOrigin(r) {
		return false
	}
	got := r.Header.Get(CSRFHeader)
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(p.CSRF)) == 1
}

// ---- uçlar ----

func (m *Manager) me(w http.ResponseWriter, r *http.Request) {
	ws, err := m.session(r)
	if errors.Is(err, ErrNoSession) {
		clearCookie(w)
		writeErr(w, http.StatusUnauthorized, "oturum açılmamış")
		return
	}
	if err != nil {
		m.log.Error("oturum okunamadı", "err", err)
		writeErr(w, http.StatusServiceUnavailable, "oturum doğrulanamadı")
		return
	}
	writeJSON(w, http.StatusOK, m.meOf(ws))
}

func (m *Manager) logout(w http.ResponseWriter, r *http.Request) {
	p, err := m.Principal(r)
	if err != nil {
		clearCookie(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !CheckCSRF(r, p) {
		writeErr(w, http.StatusForbidden, "CSRF doğrulaması başarısız")
		return
	}
	m.store.DeleteWebSession(r.Context(), p.SessionID)
	m.audit(r, p.Name, "logout", nil)
	clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// sso: GET /api/auth/sso — SPNEGO. Tarayıcı bilet göndermezse 401 +
// "WWW-Authenticate: Negotiate" döner; arayüz bunu forma düşme işareti sayar.
func (m *Manager) sso(w http.ResponseWriter, r *http.Request) {
	const method = "sso"
	if !SameOrigin(r) {
		writeErr(w, http.StatusForbidden, "çapraz site isteği")
		return
	}
	if m.krb == nil || m.ids == nil {
		writeErr(w, http.StatusNotImplemented, "Kerberos SSO yapılandırılmamış")
		return
	}
	ip, ok := m.clientIP(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "istemci adresi belirlenemedi")
		return
	}
	now := m.now()
	if m.krbFail.count(ip.String(), now) >= 10 {
		m.mLogins.WithLabelValues(method, "blocked").Inc()
		writeErr(w, http.StatusTooManyRequests, "çok sayıda başarısız Kerberos denemesi")
		return
	}
	p, err := m.krb.Authenticate(r, ip)
	if errors.Is(err, krb.ErrNoToken) {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		writeErr(w, http.StatusUnauthorized, "Kerberos bileti gönderilmedi")
		return
	}
	if err != nil {
		m.krbFail.add(ip.String(), now)
		m.mLogins.WithLabelValues(method, "invalid").Inc()
		m.log.Warn("SSO Kerberos doğrulaması başarısız", "event", "sso_failed", "ip", ip, "err", err)
		writeErr(w, http.StatusUnauthorized, "Kerberos doğrulaması başarısız")
		return
	}
	if p.Machine() {
		m.mLogins.WithLabelValues(method, "forbidden").Inc()
		writeErr(w, http.StatusForbidden, "makine hesapları giriş yapamaz")
		return
	}
	m.finish(w, r, method, p.User, "")
}

// finish kimliği ve yetkileri çözüp oturumu açar.
func (m *Manager) finish(w http.ResponseWriter, r *http.Request, method, username, display string) {
	ctx, cancel := context.WithTimeout(r.Context(), m.cfg.LookupTimeout)
	defer cancel()
	id, err := m.ids.Fresh(ctx, username)
	if errors.Is(err, identity.ErrUnknownUser) || errors.Is(err, identity.ErrDisabled) {
		m.mLogins.WithLabelValues(method, "forbidden").Inc()
		m.audit(r, policy.NormalizeUser(username), "login_denied", map[string]any{"method": method, "reason": err.Error()})
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		m.mLogins.WithLabelValues(method, "error").Inc()
		m.log.Error("kimlik çözülemedi", "user", username, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "dizine ulaşılamıyor")
		return
	}
	perms, err := m.permsFor(ctx, id)
	if err != nil {
		m.mLogins.WithLabelValues(method, "error").Inc()
		m.log.Error("rol eşlemesi okunamadı", "err", err)
		writeErr(w, http.StatusServiceUnavailable, "ayarlar okunamadı")
		return
	}
	if perms.Empty() {
		m.mLogins.WithLabelValues(method, "forbidden").Inc()
		m.audit(r, id.Username, "login_denied", map[string]any{"method": method, "reason": "no_role_group"})
		writeErr(w, http.StatusForbidden, "DNS filtresi yönetim gruplarından birine üye değilsiniz")
		return
	}
	if display == "" {
		display = id.Username
	}
	m.startSession(w, r, method, display, id, perms)
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// login: POST /api/auth/login — form girişi.
func (m *Manager) login(w http.ResponseWriter, r *http.Request) {
	const method = "form"
	if !SameOrigin(r) {
		writeErr(w, http.StatusForbidden, "çapraz site isteği")
		return
	}
	if m.dir == nil || m.ids == nil {
		writeErr(w, http.StatusNotImplemented, "LDAP yapılandırılmamış; yönetici token'ı kullanın")
		return
	}
	var in loginRequest
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "geçersiz istek")
		return
	}
	user := policy.NormalizeUser(in.Username)
	if user == "" || in.Password == "" {
		writeErr(w, http.StatusBadRequest, "kullanıcı adı ve parola gerekli")
		return
	}
	if len(user) > maxUsernameLen {
		writeErr(w, http.StatusBadRequest, "kullanıcı adı çok uzun")
		return
	}
	if strings.HasSuffix(user, "$") {
		writeErr(w, http.StatusForbidden, "makine hesapları giriş yapamaz")
		return
	}
	ip, ok := m.clientIP(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "istemci adresi belirlenemedi")
		return
	}
	now := m.now()
	blocked := func(scope string, retry time.Duration) {
		m.mLogins.WithLabelValues(method, "blocked").Inc()
		// Engelli IP veya hesap her istekte audit satırı yazdıramaz: aynı
		// (kapsam, anahtar) için blockedAuditTTL'de bir kez yazılır.
		key := scope + "|" + ip.String()
		if scope == "user" {
			key = scope + "|" + user
		}
		if m.blockedAudit.first(key, now) {
			m.audit(r, user, "login_blocked", map[string]any{"scope": scope})
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "çok fazla başarısız giriş denemesi; bir süre sonra tekrar deneyin")
	}
	if m.ipFail.count(ip.String(), now) >= m.cfg.MaxIPFailures {
		blocked("ip", m.ipFail.retryAfter(ip.String(), now))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), m.cfg.LookupTimeout)
	defer cancel()
	// Aynı hesaba eşzamanlı denemeler sıraya girer: sayaç denetimi ile bind
	// arasında başka bir deneme araya girmesin. Ardından DC'ye giden eşzamanlı
	// giriş sayısı sınırlanır; bekleme istek bağlamını dinler.
	busy := func() {
		m.mLogins.WithLabelValues(method, "error").Inc()
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusServiceUnavailable, "giriş yoğun; bir süre sonra tekrar deneyin")
	}
	lock := m.userLock(user)
	select {
	case lock <- struct{}{}:
		defer func() { <-lock }()
	case <-ctx.Done():
		busy()
		return
	}
	select {
	case m.loginSem <- struct{}{}:
		defer func() { <-m.loginSem }()
	case <-ctx.Done():
		busy()
		return
	}
	li, err := m.dir.LoginInfo(ctx, user)
	if errors.Is(err, addir.ErrNotFound) {
		// Var olmayan kullanıcı için de aynı cevap ve sayaç (kullanıcı adı tahmini).
		m.fail(w, r, user, ip, now, "unknown_user")
		return
	}
	if err != nil {
		m.mLogins.WithLabelValues(method, "error").Inc()
		m.log.Error("LDAP'a ulaşılamıyor; form girişi yapılamıyor", "event", "ldap_unavailable", "err", err)
		writeErr(w, http.StatusServiceUnavailable, "dizine (DC) ulaşılamıyor; acil durumda yönetici token'ı kullanın")
		return
	}
	limit, guard := m.userLimit(li, now)
	if guard != "" {
		m.mLogins.WithLabelValues(method, "locked_guard").Inc()
		m.audit(r, user, "login_blocked", map[string]any{"scope": guard, "bad_pwd_count": li.BadPwdCount,
			"lockout_threshold": li.Policy.Threshold, "policy_known": li.Policy.Known})
		m.log.Warn("form girişi AD hesabını kilitlememek için reddedildi", "event", "login_throttled", "user", user, "reason", guard,
			"bad_pwd_count", li.BadPwdCount, "threshold", li.Policy.Threshold, "policy", li.Policy.Source)
		writeErr(w, http.StatusTooManyRequests, "hesabınız kilitlenmek üzere veya kilitli; bir süre sonra tekrar deneyin ya da Windows'ta oturum açın")
		return
	}
	if m.userFail.count(user, now) >= limit {
		blocked("user", m.userFail.retryAfter(user, now))
		return
	}
	if li.Disabled {
		m.fail(w, r, user, ip, now, "disabled")
		return
	}
	err = m.dir.Bind(ctx, li.DN, in.Password)
	switch {
	case err == nil:
	case errors.Is(err, addir.ErrInvalidCredentials), errors.Is(err, addir.ErrAccountDisabled):
		m.fail(w, r, user, ip, now, "invalid_credentials")
		return
	case errors.Is(err, addir.ErrAccountLocked):
		m.mLogins.WithLabelValues(method, "locked_guard").Inc()
		writeErr(w, http.StatusForbidden, "hesabınız AD'de kilitli")
		return
	case errors.Is(err, addir.ErrPasswordExpired):
		m.audit(r, user, "login_denied", map[string]any{"method": method, "reason": "password_expired"})
		writeErr(w, http.StatusForbidden, "parolanızın süresi dolmuş; Windows'ta değiştirip tekrar deneyin")
		return
	case errors.Is(err, addir.ErrAccountRestricted):
		writeErr(w, http.StatusForbidden, err.Error())
		return
	default:
		m.mLogins.WithLabelValues(method, "error").Inc()
		m.log.Error("LDAP bind yapılamadı", "user", user, "err", err)
		writeErr(w, http.StatusServiceUnavailable, "dizine (DC) ulaşılamıyor; acil durumda yönetici token'ı kullanın")
		return
	}
	m.userFail.reset(user)
	m.finish(w, r, method, li.Username, li.DisplayName)
}

// userLimit kullanıcı başına başarısız deneme sınırını ve (gerekirse)
// AD hesabını korumak için denemenin hiç yapılmaması gerektiğini döner.
//
// AD eşiği T > 0 ise: AD'deki hatalı parola sayacı T-1'e ulaştıysa bir
// sonraki yanlış parola hesabı kilitler; deneme yapılmaz. Ayrıca bizim
// sınırımız T-1'i aşmaz. PSO okunamıyorsa T = AssumedThreshold sayılır.
func (m *Manager) userLimit(li addir.LoginInfo, now time.Time) (limit int, guard string) {
	limit = m.cfg.MaxUserFailures
	if li.Locked {
		return limit, "account_locked"
	}
	t := li.Policy.Threshold
	if !li.Policy.Known {
		t = m.cfg.AssumedThreshold
	}
	if t <= 0 {
		return limit, ""
	}
	if li.RecentBadPwdCount(now) >= t-1 {
		return limit, "lockout_threshold"
	}
	return max(1, min(limit, t-1)), ""
}

func (m *Manager) fail(w http.ResponseWriter, r *http.Request, user string, ip netip.Addr, now time.Time, reason string) {
	m.userFail.add(user, now)
	m.ipFail.add(ip.String(), now)
	m.mLogins.WithLabelValues("form", "invalid").Inc()
	m.audit(r, user, "login_failed", map[string]any{"method": "form", "reason": reason})
	m.log.Warn("başarısız web girişi", "event", "login_failed", "user", user, "ip", ip, "reason", reason)
	writeErr(w, http.StatusUnauthorized, "kullanıcı adı veya parola hatalı")
}

// ---- başarısızlık sayacı ----

// failures anahtar başına kayan pencere içindeki başarısızlıkları sayar.
type failures struct {
	window time.Duration
	mu     sync.Mutex
	m      map[string][]time.Time
}

func newFailures(window time.Duration) *failures {
	return &failures{window: window, m: map[string][]time.Time{}}
}

func (f *failures) prune(key string, now time.Time) []time.Time {
	ts := f.m[key]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= f.window {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(f.m, key)
	} else {
		f.m[key] = ts
	}
	return ts
}

func (f *failures) count(key string, now time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.prune(key, now))
}

func (f *failures) add(key string, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[key] = append(f.prune(key, now), now)
}

func (f *failures) reset(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, key)
}

// retryAfter en eski başarısızlığın pencereden çıkmasına kalan süredir.
func (f *failures) retryAfter(key string, now time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	ts := f.prune(key, now)
	if len(ts) == 0 {
		return 0
	}
	return f.window - now.Sub(ts[0])
}

func (f *failures) gc(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.m {
		f.prune(k, now)
	}
}

// userLock kullanıcının shard kilidini döner (kapasitesi 1 kanal; bağlam
// dinleyen Lock). Kilitler ilk kullanımda oluşturulur.
func (m *Manager) userLock(user string) chan struct{} {
	h := fnv.New32a()
	h.Write([]byte(user))
	i := h.Sum32() % userLockShards
	m.locksOnce.Do(func() {
		for j := range m.userLocks {
			m.userLocks[j] = make(chan struct{}, 1)
		}
	})
	return m.userLocks[i]
}
