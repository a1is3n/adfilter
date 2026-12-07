package api

// RADIUS (hotspot) oturum API'si: RADIUS sunucusu accounting'e göre "IP →
// kullanıcı + sanal grup" bildirir; domain heartbeat'inin RADIUS karşılığıdır.
//
//   - POST /api/v1/sessions: tek oturum ({"ip", "username", "display_name",
//     "groups"}) veya liste ({"sessions": [...]}; kısmi başarıyla 200 ve
//     {"results": [{"ip", "status": "ok|unchanged|error", "error"}]}).
//   - DELETE /api/v1/sessions/{ip}: yalnızca source=radius oturumu siler.
//
// Kimlik: "Authorization: Bearer <radius token>" (yapılandırmadan; kapsamı
// yalnızca bu iki uç). Token'ın izinli çağıran adresleri ve oturum yazabileceği
// subnet'leri vardır. Hata gövdeleri {"error": "<kod>", "message": "..."}.
// Audit'e yalnızca değişiklikler (yeni oturum, kullanıcı/grup değişimi,
// silme) ve retler yazılır; tazelemeler Prometheus sayaçlarındadır.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/a1is3n/adfilter/internal/authz"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
)

// RadiusToken RADIUS göndericisinin token'ıdır.
type RadiusToken struct {
	Name  string
	Token string
	// Callers token'ı kullanabilecek istemci adresleri; Subnets oturum
	// yazılabilecek IP aralıklarıdır. İkisi de boş olamaz.
	Callers []netip.Prefix
	Subnets []netip.Prefix
}

type radiusHash struct {
	name             string
	sum              [32]byte
	callers, subnets []netip.Prefix
}

// RADIUS hata kodları.
const (
	radErrUnauthorized  = "unauthorized"
	radErrScope         = "insufficient_scope"
	radErrCaller        = "caller_not_allowed"
	radErrOutOfScope    = "ip_out_of_scope"
	radErrKerberos      = "session_owned_by_kerberos"
	radErrInvalid       = "invalid"
	radErrNotFound      = "not_found"
	radErrInternal      = "internal"
	radiusMaxSessions   = 1000
	radiusMaxGroups     = 20
	radiusMaxBody       = 4 << 20
	radiusDenyAuditTTL  = 10 * time.Minute
	radiusEntity        = "radius_session"
	radiusMaxNameLength = 256
)

// RadiusGroupRe sanal grup adının biçimidir.
var RadiusGroupRe = regexp.MustCompile(`^radius:[a-z0-9][a-z0-9_-]{0,62}$`)

type radiusMetrics struct {
	requests *prometheus.CounterVec // endpoint, code
	sessions *prometheus.CounterVec // result
}

// EnableRadius RADIUS oturum API'sini açar. toks boşsa uç kapalıdır (POST 404).
func (s *Server) EnableRadius(toks []RadiusToken, reg prometheus.Registerer) error {
	seen := map[string]bool{}
	for _, t := range toks {
		switch {
		case t.Name == "" || len(t.Token) < 24:
			return fmt.Errorf("RADIUS token'ı %q: ad boş olamaz ve token en az 24 karakter olmalı", t.Name)
		case seen[t.Name]:
			return fmt.Errorf("RADIUS token adı %q tekrarlanıyor", t.Name)
		case len(t.Callers) == 0 || len(t.Subnets) == 0:
			return fmt.Errorf("RADIUS token'ı %q: izinli çağıran adresleri ve subnet'ler boş olamaz", t.Name)
		}
		seen[t.Name] = true
		sum := sha256.Sum256([]byte(t.Token))
		for _, a := range s.admins {
			if a.sum == sum {
				return fmt.Errorf("RADIUS token'ı %q bir yönetici token'ıyla aynı", t.Name)
			}
		}
		s.radius = append(s.radius, radiusHash{"radius:" + t.Name, sum, t.Callers, t.Subnets})
	}
	if len(s.radius) == 0 {
		return nil
	}
	s.radMetrics = &radiusMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "adfilter", Subsystem: "radius",
			Name: "requests_total", Help: "RADIUS oturum API'si istekleri; code: ok veya hata kodu."}, []string{"endpoint", "code"}),
		sessions: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "adfilter", Subsystem: "radius",
			Name: "sessions_total", Help: "RADIUS oturum kayıtları; result: ok (yeni/değişti), unchanged (tazeleme), deleted veya hata kodu."},
			[]string{"result"}),
	}
	if reg != nil {
		reg.MustRegister(s.radMetrics.requests, s.radMetrics.sessions)
	}
	return nil
}

// radiusToken Bearer token'ı RADIUS token'larıyla sabit zamanlı karşılaştırır.
func (s *Server) radiusToken(r *http.Request) *radiusHash {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(s.radius) == 0 {
		return nil
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	var found *radiusHash
	for i := range s.radius {
		if subtle.ConstantTimeCompare(sum[:], s.radius[i].sum[:]) == 1 {
			found = &s.radius[i]
		}
	}
	return found
}

func writeCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func inPrefixes(ip netip.Addr, ps []netip.Prefix) bool {
	ip = ip.Unmap()
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// radiusDeny reddi yazar ve audit'e kaydeder (denyAudit).
func (s *Server) radiusDeny(w http.ResponseWriter, r *http.Request, endpoint, actor string, status int, code, msg string) {
	s.radCount(endpoint, code)
	s.denyAudit(r.Context(), store.Actor{Name: actor, RemoteAddr: remoteAddr(r)}, code, remoteAddr(r),
		map[string]string{"method": r.Method, "path": r.URL.Path, "error": code})
	writeCode(w, status, code, msg)
}

// denyAudit reddi audit'e aynı (token, kod, anahtar) için radiusDenyAuditTTL'de
// bir kez yazar: gönderici 10 sn'de bir değişenleri, 5 dk'da bir hepsini
// yollar; yanlış ayar veya Kerberos'a ait bir IP audit'i şişirmesin.
func (s *Server) denyAudit(ctx context.Context, a store.Actor, code, key string, data map[string]string) {
	k := a.Name + "|" + code + "|" + key
	now := time.Now()
	s.liveMu.Lock()
	last, seen := s.radDenied[k]
	write := !seen || now.Sub(last) >= radiusDenyAuditTTL
	if write {
		s.radDenied[k] = now
		for x, t := range s.radDenied {
			if now.Sub(t) >= radiusDenyAuditTTL {
				delete(s.radDenied, x)
			}
		}
	}
	s.liveMu.Unlock()
	if write {
		s.audit(ctx, a, "denied", radiusEntity, key, data)
	}
}

func (s *Server) radCount(endpoint, code string) {
	if s.radMetrics != nil {
		s.radMetrics.requests.WithLabelValues(endpoint, code).Inc()
	}
}

func (s *Server) radResult(result string) {
	if s.radMetrics != nil {
		s.radMetrics.sessions.WithLabelValues(result).Inc()
	}
}

// radiusAuth RADIUS token'ını ve çağıran adresini doğrular. Token RADIUS
// token'ı değilse: yönetici/web kimliği geçerliyse 403 insufficient_scope,
// değilse 401.
func (s *Server) radiusAuth(w http.ResponseWriter, r *http.Request, endpoint string) (*radiusHash, bool) {
	t := s.radiusToken(r)
	if t == nil {
		if _, ok := s.principal(w, r); ok {
			s.radCount(endpoint, radErrScope)
			writeCode(w, http.StatusForbidden, radErrScope, "bu uç yalnızca RADIUS token'ıyla kullanılır")
		} else {
			s.radCount(endpoint, radErrUnauthorized)
		}
		return nil, false
	}
	caller, err := netip.ParseAddr(remoteAddr(r))
	if err != nil || !inPrefixes(caller, t.callers) {
		s.radiusDeny(w, r, endpoint, t.name, http.StatusForbidden, radErrCaller, "bu adresten RADIUS token'ı kullanılamaz")
		return nil, false
	}
	return t, true
}

type radiusIn struct {
	IP          string   `json:"ip"`
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Groups      []string `json:"groups"`
}

type radiusOut struct {
	IP      string `json:"ip"`
	Status  string `json:"status"` // ok, unchanged, error
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// radiusItemErr tek oturumun hatasıdır.
type radiusItemErr struct {
	status int
	code   string
	msg    string
}

func (e *radiusItemErr) Error() string { return e.msg }

func cleanName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > radiusMaxNameLength || strings.ContainsFunc(s, unicode.IsControl) {
		return "", false
	}
	return s, true
}

// parseRadius tek kaydı doğrular.
func parseRadius(in radiusIn, subnets []netip.Prefix) (store.RadiusSession, *radiusItemErr) {
	bad := func(format string, a ...any) *radiusItemErr {
		return &radiusItemErr{http.StatusBadRequest, radErrInvalid, fmt.Sprintf(format, a...)}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil || ip.Zone() != "" {
		return store.RadiusSession{}, bad("geçersiz IP %q", in.IP)
	}
	ip = ip.Unmap()
	if !inPrefixes(ip, subnets) {
		return store.RadiusSession{}, &radiusItemErr{http.StatusForbidden, radErrOutOfScope, "IP izinli subnet'lerin dışında: " + ip.String()}
	}
	user, ok := cleanName(in.Username)
	if !ok || user == "" {
		return store.RadiusSession{}, bad("kullanıcı adı boş, çok uzun veya geçersiz karakter içeriyor")
	}
	// Kural eşleşmesi NormalizeUser ile yapılır: "ALAN\\ad" ve "ad@alan" kırpılır.
	// RADIUS kullanıcı adı AD biçiminde gelmez; kırpılan ad hem başka bir
	// kullanıcıyla çakışır hem de ("@misafir" gibi) boşalıp oturumu bozar.
	if strings.ContainsAny(user, "\\@") || policy.NormalizeUser(user) == "" {
		return store.RadiusSession{}, bad("kullanıcı adı '\\' veya '@' içeremez")
	}
	name, ok := cleanName(in.DisplayName)
	if !ok {
		return store.RadiusSession{}, bad("display_name çok uzun veya geçersiz karakter içeriyor")
	}
	if len(in.Groups) > radiusMaxGroups {
		return store.RadiusSession{}, bad("en fazla %d grup", radiusMaxGroups)
	}
	groups := make([]string, 0, len(in.Groups))
	for _, g := range in.Groups {
		g = strings.TrimSpace(g)
		if !RadiusGroupRe.MatchString(g) {
			return store.RadiusSession{}, bad("geçersiz grup %q: radius:<ad> biçiminde olmalı (küçük harf, rakam, - ve _)", g)
		}
		if !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	slices.Sort(groups)
	return store.RadiusSession{IP: ip, Username: user, DisplayName: name, Groups: groups}, nil
}

// upsertRadius bir kaydı yazar ve sonucu döner; touch tazelemede doludur.
func (s *Server) upsertRadius(ctx context.Context, t *radiusHash, actor store.Actor, in radiusIn, now time.Time) (radiusOut, *state.Touch) {
	rs, ierr := parseRadius(in, t.subnets)
	if ierr != nil {
		s.radResult(ierr.code)
		return radiusOut{IP: strings.TrimSpace(in.IP), Status: "error", Error: ierr.code, Message: ierr.msg}, nil
	}
	out := radiusOut{IP: rs.IP.String()}
	ch, err := s.Store.UpsertRadiusSession(ctx, actor, rs, now)
	switch {
	case errors.Is(err, store.ErrOwnedByKerberos):
		s.radResult(radErrKerberos)
		s.denyAudit(ctx, actor, radErrKerberos, out.IP, map[string]string{"error": radErrKerberos})
		out.Status, out.Error, out.Message = "error", radErrKerberos, err.Error()
		return out, nil
	case err != nil:
		var ve *store.ValidationError
		if errors.As(err, &ve) {
			s.radResult(radErrInvalid)
			out.Status, out.Error, out.Message = "error", radErrInvalid, ve.Msg
			return out, nil
		}
		s.Log.Error("RADIUS oturumu kaydedilemedi", "ip", out.IP, "err", err)
		s.radResult(radErrInternal)
		out.Status, out.Error, out.Message = "error", radErrInternal, "oturum kaydedilemedi"
		return out, nil
	case !ch.Changed:
		s.radResult("unchanged")
		out.Status = "unchanged"
		return out, &state.Touch{IP: rs.IP, LastSeen: now}
	}
	s.radResult("ok")
	out.Status = "ok"
	event, msg := "session_change", "RADIUS oturumu değişti"
	if ch.Created {
		event, msg = "session_open", "RADIUS oturumu açıldı"
	}
	// Graylog'a tam kullanıcı adı (T.C. kimlik no) gitmez: maskeli ad ve ad soyad.
	// Alan adları heartbeat olaylarıyla tür çakışmasın (Graylog indeksi):
	// heartbeat'te "groups" grup sayısıdır (long), "source" ise Graylog'un
	// kendi alanıdır (gönderen); bu yüzden radius_groups ve session_source.
	s.Log.Info(msg, "event", event, "session_source", store.SourceRadius, "ip", out.IP, "user", store.MaskUsername(rs.Username),
		"display_name", ch.Person.DisplayName, "radius_groups", strings.Join(rs.Groups, ","), "token", actor.Name)
	return out, nil
}

func radiusStatus(code string) int {
	switch code {
	case radErrInvalid:
		return http.StatusBadRequest
	case radErrOutOfScope:
		return http.StatusForbidden
	case radErrKerberos:
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// postRadiusSessions POST /api/v1/sessions.
func (s *Server) postRadiusSessions(w http.ResponseWriter, r *http.Request) {
	const ep = "upsert"
	if len(s.radius) == 0 {
		writeCode(w, http.StatusNotFound, radErrNotFound, "RADIUS oturum API'si yapılandırılmamış")
		return
	}
	t, ok := s.radiusAuth(w, r, ep)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, radiusMaxBody))
	if err != nil {
		s.radCount(ep, radErrInvalid)
		writeCode(w, http.StatusBadRequest, radErrInvalid, "gövde okunamadı veya çok büyük")
		return
	}
	var list struct {
		Sessions *[]radiusIn `json:"sessions"`
	}
	var single radiusIn
	if err := json.Unmarshal(body, &list); err != nil {
		s.radCount(ep, radErrInvalid)
		writeCode(w, http.StatusBadRequest, radErrInvalid, "geçersiz JSON: "+err.Error())
		return
	}
	isList := list.Sessions != nil
	var items []radiusIn
	if isList {
		items = *list.Sessions
		if len(items) > radiusMaxSessions {
			s.radCount(ep, radErrInvalid)
			writeCode(w, http.StatusBadRequest, radErrInvalid, fmt.Sprintf("bir istekte en fazla %d oturum", radiusMaxSessions))
			return
		}
	} else {
		if err := json.Unmarshal(body, &single); err != nil {
			s.radCount(ep, radErrInvalid)
			writeCode(w, http.StatusBadRequest, radErrInvalid, "geçersiz JSON: "+err.Error())
			return
		}
		items = []radiusIn{single}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	defer cancel()
	actor := store.Actor{Name: t.name, RemoteAddr: remoteAddr(r)}
	now := time.Now()
	results := make([]radiusOut, 0, len(items))
	var touches []state.Touch
	for _, in := range items {
		out, touch := s.upsertRadius(ctx, t, actor, in, now)
		results = append(results, out)
		if touch != nil {
			touches = append(touches, *touch)
		}
	}
	if len(touches) > 0 && s.Hub != nil {
		if err := s.Hub.PublishTouches(ctx, touches); err != nil {
			s.Log.Warn("RADIUS oturum tazelemeleri düğümlere yayınlanamadı", "count", len(touches), "err", err)
		}
	}
	if isList {
		s.radCount(ep, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
		return
	}
	out := results[0]
	if out.Status == "error" {
		s.radCount(ep, out.Error)
		writeCode(w, radiusStatus(out.Error), out.Error, out.Message)
		return
	}
	s.radCount(ep, "ok")
	writeJSON(w, http.StatusOK, out)
}

// deleteSessionRoute DELETE /api/v1/sessions/{ip}: RADIUS token'ıyla gelirse
// RADIUS oturumunu, değilse (manage yetkisiyle) herhangi bir oturumu siler.
func (s *Server) deleteSessionRoute() http.HandlerFunc {
	manage := s.require(authz.Manage, s.deleteSession)
	return func(w http.ResponseWriter, r *http.Request) {
		if s.radiusToken(r) == nil {
			manage(w, r)
			return
		}
		s.deleteRadiusSession(w, r)
	}
}

func (s *Server) deleteRadiusSession(w http.ResponseWriter, r *http.Request) {
	const ep = "delete"
	t, ok := s.radiusAuth(w, r, ep)
	if !ok {
		return
	}
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		s.radCount(ep, radErrInvalid)
		writeCode(w, http.StatusBadRequest, radErrInvalid, "geçersiz IP")
		return
	}
	ip = ip.Unmap()
	if !inPrefixes(ip, t.subnets) {
		s.radiusDeny(w, r, ep, t.name, http.StatusForbidden, radErrOutOfScope, "IP izinli subnet'lerin dışında: "+ip.String())
		return
	}
	actor := store.Actor{Name: t.name, RemoteAddr: remoteAddr(r)}
	p, err := s.Store.DeleteRadiusSession(r.Context(), actor, ip)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.radCount(ep, radErrNotFound)
		writeCode(w, http.StatusNotFound, radErrNotFound, "bu IP'de oturum yok")
		return
	case errors.Is(err, store.ErrOwnedByKerberos):
		s.radiusDeny(w, r, ep, t.name, http.StatusConflict, radErrKerberos, err.Error())
		return
	case err != nil:
		s.Log.Error("RADIUS oturumu silinemedi", "ip", ip, "err", err)
		s.radCount(ep, radErrInternal)
		writeCode(w, http.StatusInternalServerError, radErrInternal, "oturum silinemedi")
		return
	}
	s.radCount(ep, "ok")
	s.radResult("deleted")
	s.Log.Info("RADIUS oturumu kapandı", "event", "session_close", "session_source", store.SourceRadius, "ip", ip.String(),
		"user", store.MaskUsername(p.Username), "display_name", p.DisplayName, "token", t.name)
	writeJSON(w, http.StatusOK, radiusOut{IP: ip.String(), Status: "deleted"})
}
