// Package api, adfilter-api'nin yönetim REST API'sidir (/api/v1).
//
// Kimlik iki yoldan gelir:
//   - Web oturumu (webauth): AD kullanıcısı, yetkiler rol gruplarından.
//     Durum değiştiren isteklerde CSRF token'ı ve aynı site kaynağı aranır.
//   - Yönetici token'ı ("Authorization: Bearer <token>"): yapılandırmadan;
//     DC'ye ulaşılamadığında acil erişim yoludur. Ayarlardan kapatılabilir
//     (admin_tokens_enabled) ve her kullanımı audit log'a yazılır.
//
// Yetkiler (authz): view (salt okunur), manage (yönetim, view'ı kapsar),
// logs (ham sorgu logları; KVKK gereği ayrıca verilir, her arama audit
// log'a yazılır).
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/stream"
	"github.com/a1is3n/adfilter/internal/webauth"
)

// Yetki adları (yapılandırma ve testler için).
const (
	PermView   = string(authz.View)
	PermManage = string(authz.Manage)
	PermLogs   = string(authz.Logs)
)

// AdminToken bir yönetici token'ıdır. Permissions boşsa yalnızca PermManage.
type AdminToken struct {
	Name        string
	Token       string
	Permissions []string
}

type adminHash struct {
	name  string
	sum   [32]byte
	perms authz.Set
}

// WebAuth web arayüzü oturumlarıdır (*webauth.Manager).
type WebAuth interface {
	Register(mux *http.ServeMux)
	Principal(r *http.Request) (*authz.Principal, error)
}

// Server REST API sunucusudur.
type Server struct {
	Store *store.Store
	Hub   *stream.Hub
	Blobs *blob.Store
	Log   *slog.Logger
	// MaxListBytes kategori listesi yüklemelerinin üst sınırıdır.
	MaxListBytes int64

	// Public, yönetici token'ı gerektirmeyen ek uçları (heartbeat) kaydeder.
	Public func(mux *http.ServeMux)
	// Logs ham sorgu logu aramasıdır (ClickHouse); nil ise uç 503 döner.
	Logs LogSearcher
	// Web nil değilse çerezli web oturumları kabul edilir.
	Web WebAuth
	// Directory ve Identities AD yapılandırılmışsa doludur (grup/kullanıcı
	// adından SID çözme, simülasyonda kullanıcının grupları).
	Directory  Directory
	Identities Identities
	// UI web arayüzü dosyalarını sunar (/api dışındaki yollar); nil olabilir.
	UI http.Handler
	// PanelHosts panel, API ve heartbeat'in sunulduğu adlardır (küçük harf).
	// Başka adla gelen istekler engelleme sayfasını görür.
	PanelHosts []string
	// Roles yapılandırmadaki web rol gruplarının salt okunur görünümüdür.
	Roles func() RolesView
	// Updater blocklist güncelleyicisi; nil ise kaynaklar elle güncellenemez.
	Updater ListUpdater
	// Stats dashboard ve raporların özet sorgularıdır (ClickHouse); nil ise 503.
	Stats StatsSource
	// Ops sistem durumu ve e-posta işlemleridir; nil ise 503.
	Ops Ops
	// ListMissing / ListsMissing simülasyon derlemesinde açılamayan
	// kategori listelerini bildirir (log, metrik, yeniden indirme).
	ListMissing  func(category, sha string, err error)
	ListsMissing func(n int)

	bp     blockPageState
	admins []adminHash
	sim    simulator

	tokMu     sync.Mutex
	tokAt     time.Time
	tokOn     bool
	liveMu    sync.Mutex
	liveAudit map[string]liveMark

	radius     []radiusHash
	radMetrics *radiusMetrics
	radDenied  map[string]time.Time // liveMu ile korunur
	peopleHits map[string]peopleHit // kişi araması önbelleği; liveMu ile korunur
}

// New sunucuyu oluşturur. En az bir yönetici token'ı gerekir (acil erişim).
func New(st *store.Store, hub *stream.Hub, blobs *blob.Store, log *slog.Logger, admins []AdminToken) (*Server, error) {
	s := &Server{Store: st, Hub: hub, Blobs: blobs, Log: log, MaxListBytes: 512 << 20, liveAudit: map[string]liveMark{},
		radDenied: map[string]time.Time{}}
	seen := map[string]bool{}
	for _, a := range admins {
		if a.Name == "" || len(a.Token) < 24 {
			return nil, fmt.Errorf("yönetici token'ı %q: ad boş olamaz ve token en az 24 karakter olmalı", a.Name)
		}
		if seen[a.Name] {
			return nil, fmt.Errorf("yönetici token adı %q tekrarlanıyor", a.Name)
		}
		seen[a.Name] = true
		perms := authz.Set{}
		if len(a.Permissions) == 0 {
			perms[authz.Manage] = true
		}
		for _, p := range a.Permissions {
			if !authz.Perm(p).Valid() {
				return nil, fmt.Errorf("yönetici token'ı %q: bilinmeyen yetki %q (%s, %s, %s)", a.Name, p, PermView, PermManage, PermLogs)
			}
			perms[authz.Perm(p)] = true
		}
		s.admins = append(s.admins, adminHash{a.Name, sha256.Sum256([]byte(a.Token)), perms})
	}
	if len(s.admins) == 0 {
		return nil, errors.New("en az bir yönetici token'ı tanımlanmalı")
	}
	s.sim.store, s.sim.lists = st, blobs
	return s, nil
}

// authenticate token'ı tüm yönetici token'larıyla sabit zamanlı karşılaştırır.
func (s *Server) authenticate(tok string) (*adminHash, bool) {
	sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	var found *adminHash
	for i := range s.admins {
		if subtle.ConstantTimeCompare(sum[:], s.admins[i].sum[:]) == 1 {
			found = &s.admins[i]
		}
	}
	return found, found != nil
}

// tokensEnabled ayarı 5 sn cache'ler.
func (s *Server) tokensEnabled(ctx context.Context) (bool, error) {
	s.tokMu.Lock()
	defer s.tokMu.Unlock()
	if time.Since(s.tokAt) < 5*time.Second {
		return s.tokOn, nil
	}
	st, err := s.Store.GetSettings(ctx)
	if err != nil {
		return false, err
	}
	s.tokOn, s.tokAt = st.TokensEnabled(), time.Now()
	return s.tokOn, nil
}

// invalidateTokenSetting ayar değişince cache'i boşaltır.
func (s *Server) invalidateTokenSetting() {
	s.tokMu.Lock()
	s.tokAt = time.Time{}
	s.tokMu.Unlock()
}

type ctxKey struct{}
type principalKey struct{}

func actorFrom(ctx context.Context) store.Actor { return ctx.Value(ctxKey{}).(store.Actor) }

func principalFrom(ctx context.Context) *authz.Principal {
	p, _ := ctx.Value(principalKey{}).(*authz.Principal)
	return p
}

// remoteAddr isteğin kaynak adresidir (audit için). Yönetim API'si proxy
// arkasında çalışmadığından X-Forwarded-For'a güvenilmez.
func remoteAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) audit(ctx context.Context, a store.Actor, action, entity, key string, data any) {
	if err := s.Store.RecordAudit(context.WithoutCancel(ctx), a, action, entity, key, data); err != nil {
		s.Log.Error("audit kaydı yazılamadı", "action", action, "actor", a.Name, "err", err)
	}
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// principal isteğin sahibini belirler; false dönerse cevap yazılmıştır.
func (s *Server) principal(w http.ResponseWriter, r *http.Request) (*authz.Principal, bool) {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		a, ok := s.authenticate(tok)
		if !ok && s.radiusToken(r) != nil {
			// RADIUS token'ı yalnızca RADIUS oturum uçlarında geçerlidir.
			s.radCount("other", radErrScope)
			writeCode(w, http.StatusForbidden, radErrScope, "RADIUS token'ı bu uçta kullanılamaz")
			return nil, false
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="adfilter"`)
			writeErr(w, http.StatusUnauthorized, "geçersiz token")
			return nil, false
		}
		actor := store.Actor{Name: a.name, RemoteAddr: remoteAddr(r)}
		on, err := s.tokensEnabled(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return nil, false
		}
		if !on {
			s.audit(r.Context(), actor, "token_rejected", "admin_token", a.name, map[string]string{"method": r.Method, "path": r.URL.Path})
			writeErr(w, http.StatusUnauthorized, "yönetici token'ları ayarlardan kapatılmış")
			return nil, false
		}
		// Her kullanım kaydedilir (acil erişim yolu).
		if err := s.Store.RecordAudit(r.Context(), actor, "token_use", "admin_token", a.name,
			map[string]string{"method": r.Method, "path": r.URL.Path}); err != nil {
			s.fail(w, r, err)
			return nil, false
		}
		return &authz.Principal{Name: a.name, Kind: authz.KindToken, Perms: a.perms, RemoteAddr: actor.RemoteAddr}, true
	}
	if s.Web != nil {
		p, err := s.Web.Principal(r)
		switch {
		case err == nil:
			if !safeMethod(r.Method) && !webauth.CheckCSRF(r, p) {
				writeErr(w, http.StatusForbidden, "CSRF doğrulaması başarısız; sayfayı yenileyin")
				return nil, false
			}
			return p, true
		case !errors.Is(err, webauth.ErrNoSession):
			s.Log.Error("web oturumu doğrulanamadı", "err", err)
			writeErr(w, http.StatusServiceUnavailable, "oturum doğrulanamadı")
			return nil, false
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="adfilter"`)
	writeErr(w, http.StatusUnauthorized, "kimlik doğrulama gerekli")
	return nil, false
}

// require kimliği doğrular ve perm yetkisini arar. Ham log uçlarına yetkisiz
// erişim denemeleri audit log'a yazılır.
func (s *Server) require(perm authz.Perm, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.principal(w, r)
		if !ok {
			return
		}
		actor := store.Actor{Name: p.Name, RemoteAddr: p.RemoteAddr}
		if !p.Perms.Has(perm) {
			if perm == authz.Logs {
				s.audit(r.Context(), actor, "denied", EntityQueryLog, "", map[string]string{"path": r.URL.Path})
			}
			writeErr(w, http.StatusForbidden, "bu işlem için "+string(perm)+" yetkisi gerekli")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, actor)
		ctx = context.WithValue(ctx, principalKey{}, p)
		h(w, r.WithContext(ctx))
	}
}

// Handler REST API ve web arayüzü yönlendiricisini döner.
func (s *Server) Handler() http.Handler {
	s.sim.mu.Lock()
	s.sim.onMissing, s.sim.missingCount = s.ListMissing, s.ListsMissing
	s.sim.mu.Unlock()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.Pool().Ping(r.Context()); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "veritabanına erişilemiyor")
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ready"})
	})

	if s.Public != nil {
		s.Public(mux)
	}
	if s.Web != nil {
		s.Web.Register(mux)
	}

	view := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, s.require(authz.View, fn)) }
	h := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, s.require(authz.Manage, fn)) }
	view("GET /api/v1/state", s.getState)
	view("GET /api/v1/me", s.getMe)

	h("GET /api/v1/settings", s.getSettings)
	h("PUT /api/v1/settings", s.putSettings)

	view("GET /api/v1/policies", s.listPolicies)
	h("POST /api/v1/policies", s.createPolicy)
	view("GET /api/v1/policies/{id}", s.getPolicy)
	h("PUT /api/v1/policies/{id}", s.updatePolicy)
	h("DELETE /api/v1/policies/{id}", s.deletePolicy)

	view("GET /api/v1/lists", s.listListEntries)
	h("POST /api/v1/lists", s.createListEntry)
	view("GET /api/v1/lists/{id}", s.getListEntry)
	h("PUT /api/v1/lists/{id}", s.updateListEntry)
	h("DELETE /api/v1/lists/{id}", s.deleteListEntry)

	view("GET /api/v1/rules", s.listRules)
	h("POST /api/v1/rules", s.createRule)
	h("PUT /api/v1/rules/order", s.reorderRules)
	view("GET /api/v1/rules/{id}", s.getRule)
	h("PUT /api/v1/rules/{id}", s.updateRule)
	h("DELETE /api/v1/rules/{id}", s.deleteRule)

	view("GET /api/v1/categories", s.listCategories)
	h("POST /api/v1/categories", s.createCategory)
	view("GET /api/v1/categories/{id}", s.getCategory)
	h("PATCH /api/v1/categories/{id}", s.patchCategory)
	h("DELETE /api/v1/categories/{id}", s.deleteCategory)
	h("PUT /api/v1/categories/{id}/list", s.putCategoryList)

	view("GET /api/v1/sources", s.listSources)
	h("POST /api/v1/sources", s.createSource)
	h("PUT /api/v1/sources/{id}", s.updateSource)
	h("DELETE /api/v1/sources/{id}", s.deleteSource)
	h("POST /api/v1/sources/{id}/refresh", s.refreshSource)
	h("POST /api/v1/sources/{id}/approve", s.approveSource)
	h("GET /api/v1/categories/{id}/list", s.getCategoryList)

	mux.HandleFunc("GET /api/v1/sessions", s.require(authz.Logs, s.listSessions))
	mux.HandleFunc("POST /api/v1/sessions", s.postRadiusSessions) // RADIUS token'ı (radius.go)
	mux.HandleFunc("DELETE /api/v1/sessions/{ip}", s.deleteSessionRoute())
	mux.HandleFunc("GET /api/v1/people/{id}", s.require(authz.Logs, s.revealPerson))

	h("GET /api/v1/nodes", s.listNodes)
	h("POST /api/v1/nodes", s.createNode)
	h("DELETE /api/v1/nodes/{id}", s.revokeNode)

	h("GET /api/v1/audit", s.listAudit)
	view("POST /api/v1/simulate", s.simulate)

	h("GET /api/v1/web/roles", s.getRoles)
	h("GET /api/v1/directory/groups", s.lookupGroup)
	h("GET /api/v1/directory/users", s.lookupUser)

	mux.HandleFunc("GET /api/v1/logs", s.require(authz.Logs, s.searchLogs))

	view("GET /api/v1/dashboard", s.dashboard)
	view("GET /api/v1/reports/{kind}", s.getReport)
	view("GET /api/v1/status", s.getStatus)
	view("GET /api/v1/alerts", s.listAlerts)
	h("GET /api/v1/notify", s.getNotify)
	h("PUT /api/v1/notify", s.putNotify)
	h("POST /api/v1/notify/test", s.testMail)
	h("POST /api/v1/notify/report", s.sendReportNow)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "bulunamadı") })
	if s.UI != nil {
		mux.Handle("/", s.UI)
	}
	return s.hostRouter(securityHeaders(mux))
}

// getMe: GET /api/v1/me — istek sahibinin adı, türü ve yetkileri.
func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	writeJSON(w, 200, map[string]any{"name": p.Name, "kind": p.Kind, "permissions": p.Perms.List()})
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// ---- yardımcılar ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// fail store hatalarını HTTP durum kodlarına eşler.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ve *store.ValidationError
	var ce *store.ConflictError
	switch {
	case errors.As(err, &ve):
		writeErr(w, http.StatusBadRequest, ve.Msg)
	case errors.As(err, &ce):
		writeErr(w, http.StatusConflict, ce.Msg)
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrVersionConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrPreconditionNeed):
		writeErr(w, http.StatusPreconditionRequired, err.Error())
	case errors.Is(err, context.Canceled):
		// istemci vazgeçti
	default:
		s.Log.Error("istek başarısız", "method", r.Method, "path", r.URL.Path, "err", err)
		writeErr(w, http.StatusInternalServerError, "iç hata")
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "geçersiz JSON: "+err.Error())
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request) (uint32, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil || id == 0 {
		writeErr(w, http.StatusNotFound, "kayıt bulunamadı")
		return 0, false
	}
	return uint32(id), true
}

// etag sürüm numarasını ETag biçimine çevirir.
func etag(v int32) string { return fmt.Sprintf(`"%d"`, v) }

// ifMatchVersion If-Match başlığındaki sürümü okur; başlık yoksa 0
// (sürüm denetimi yapılmaz).
func ifMatchVersion(w http.ResponseWriter, r *http.Request) (int32, bool) {
	h := strings.TrimSpace(r.Header.Get("If-Match"))
	if h == "" {
		return 0, true
	}
	v, err := strconv.ParseInt(strings.Trim(strings.TrimPrefix(h, "W/"), `"`), 10, 32)
	if err != nil || v <= 0 {
		writeErr(w, http.StatusBadRequest, "geçersiz If-Match başlığı")
		return 0, false
	}
	return int32(v), true
}
