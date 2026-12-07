package api

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/blob"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
)

func (s *Server) getState(w http.ResponseWriter, r *http.Request) {
	v, err := s.Store.Version(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]uint64{"version": v})
}

// ---- ayarlar ----

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.Store.GetSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(st.Version))
	writeJSON(w, 200, st)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	var in state.Settings
	if !decode(w, r, &in) {
		return
	}
	before, err := s.Store.GetSettings(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := s.Store.UpdateSettings(r.Context(), actorFrom(r.Context()), in, ver)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.invalidateTokenSetting()
	// Yönlendirme değişikliği filtreyi atlatabilir: audit'ten ayrı, alarm
	// kurulabilecek bir olay olarak da loglanır.
	if !slices.Equal(before.Upstreams, st.Upstreams) || !slices.EqualFunc(before.Forwarders, st.Forwarders,
		func(a, b state.Forwarder) bool { return a.Domain == b.Domain && slices.Equal(a.Servers, b.Servers) }) {
		s.Log.Warn("DNS yönlendirme ayarları değişti", "event", "dns_forwarding_changed", "actor", actorFrom(r.Context()).Name,
			"forwarders", forwardersText(st.Forwarders), "upstreams", strings.Join(st.Upstreams, ","),
			"before_forwarders", forwardersText(before.Forwarders), "before_upstreams", strings.Join(before.Upstreams, ","))
	}
	w.Header().Set("ETag", etag(st.Version))
	writeJSON(w, 200, st)
}

func forwardersText(fs []state.Forwarder) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, f.Domain+"="+strings.Join(f.Servers, "+"))
	}
	return strings.Join(parts, " ")
}

// ---- politikalar ----

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Store.ListPolicies(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, ps)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, err := s.Store.GetPolicy(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(p.Version))
	writeJSON(w, 200, p)
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	var in store.PolicyInput
	if !decode(w, r, &in) {
		return
	}
	p, err := s.Store.CreatePolicy(r.Context(), actorFrom(r.Context()), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(p.Version))
	w.Header().Set("Location", "/api/v1/policies/"+strconv.Itoa(int(p.ID)))
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	var in store.PolicyInput
	if !decode(w, r, &in) {
		return
	}
	p, err := s.Store.UpdatePolicy(r.Context(), actorFrom(r.Context()), id, in, ver)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(p.Version))
	writeJSON(w, 200, p)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeletePolicy(r.Context(), actorFrom(r.Context()), id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- kurallar ----

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	rules, tag, err := s.Store.ListRules(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", tag)
	writeJSON(w, 200, redactRules(r.Context(), rules))
}

func (s *Server) getRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rule, err := s.Store.GetRule(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(rule.Version))
	writeJSON(w, 200, redactRules(r.Context(), []store.Rule{*rule})[0])
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request) {
	var in store.RuleInput
	if !decode(w, r, &in) {
		return
	}
	rule, err := s.Store.CreateRule(r.Context(), actorFrom(r.Context()), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(rule.Version))
	w.Header().Set("Location", "/api/v1/rules/"+strconv.Itoa(int(rule.ID)))
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	var in store.RuleInput
	if !decode(w, r, &in) {
		return
	}
	rule, err := s.Store.UpdateRule(r.Context(), actorFrom(r.Context()), id, in, ver)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(rule.Version))
	writeJSON(w, 200, rule)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteRule(r.Context(), actorFrom(r.Context()), id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// reorderRules: PUT /api/v1/rules/order {"ids": [...]}; If-Match, GET
// /api/v1/rules'tan alınan ETag olmalıdır.
func (s *Server) reorderRules(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []uint32 `json:"ids"`
	}
	if !decode(w, r, &in) {
		return
	}
	rules, tag, err := s.Store.ReorderRules(r.Context(), actorFrom(r.Context()), in.IDs, r.Header.Get("If-Match"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", tag)
	writeJSON(w, 200, rules)
}

// ---- kategoriler ----

func (s *Server) listCategories(w http.ResponseWriter, r *http.Request) {
	cs, err := s.Store.ListCategories(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, cs)
}

func (s *Server) getCategory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetCategory(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(c.Version))
	writeJSON(w, 200, c)
}

func (s *Server) createCategory(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decode(w, r, &in) {
		return
	}
	c, err := s.Store.CreateCategory(r.Context(), actorFrom(r.Context()), in.Name, in.Description, false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/categories/"+strconv.Itoa(int(c.ID)))
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) patchCategory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	var in struct {
		Description   *string `json:"description"`
		BlockResponse *string `json:"block_response"` // "" => politikadaki tip
	}
	if !decode(w, r, &in) {
		return
	}
	var c *store.Category
	var err error
	if in.Description != nil {
		if c, err = s.Store.UpdateCategoryDescription(r.Context(), actorFrom(r.Context()), id, *in.Description, ver); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if in.BlockResponse != nil {
		if c, err = s.Store.SetCategoryBlockResponse(r.Context(), actorFrom(r.Context()), id, *in.BlockResponse); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if c == nil {
		writeErr(w, http.StatusBadRequest, "description veya block_response gerekli")
		return
	}
	w.Header().Set("ETag", etag(c.Version))
	writeJSON(w, 200, c)
}

func (s *Server) deleteCategory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteCategory(r.Context(), actorFrom(r.Context()), id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// putCategoryList kategori listesini düz metin gövdeden (satır başına bir
// domain; hosts ve adblock biçimleri de kabul edilir) değiştirir.
func (s *Server) putCategoryList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	cur, err := s.Store.GetCategory(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if cur.Builtin {
		writeErr(w, http.StatusConflict, "yerleşik kategorinin listesi değiştirilemez")
		return
	}
	body := http.MaxBytesReader(w, r.Body, s.MaxListBytes)
	domains, err := blob.Canonical(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "liste çok büyük")
			return
		}
		writeErr(w, http.StatusBadRequest, "liste okunamadı: "+err.Error())
		return
	}
	sha, n, err := s.Blobs.Put(domains)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.Store.SetCategoryList(r.Context(), actorFrom(r.Context()), id, sha, n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) getCategoryList(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetCategory(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if c.SHA256 == "" {
		return
	}
	rc, err := s.Blobs.OpenList(c.SHA256)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rc.Close()
	io.Copy(w, rc)
}

// ---- oturumlar ----

// sessionView bir oturumu etkin politikasıyla birlikte gösterir.
type sessionView struct {
	store.Session
	PolicyID   uint32 `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	RuleID     uint32 `json:"rule_id"`
	Reason     string `json:"reason"`
	// RADIUS kişisinde Username maskelidir (people.go).
	DisplayName string `json:"display_name,omitempty"`
	Person      int64  `json:"person,omitempty"`
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	ss, err := s.Store.ListSessions(r.Context(), time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var names []string
	for _, x := range ss {
		if x.Source == store.SourceRadius {
			names = append(names, x.Username)
		}
	}
	ps, err := s.people(r.Context(), names)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]sessionView, 0, len(ss))
	for _, x := range ss {
		v := sessionView{Session: x}
		if x.Source == store.SourceRadius {
			v.Username, v.DisplayName, v.Person = maskPerson(ps, x.Username)
			if v.Person == 0 { // kişi kaydı yoksa da tam ad gösterilmez
				v.Username = store.MaskUsername(x.Username)
			}
		}
		sess := policy.Session{IP: x.IP, Username: x.Username, UserSID: x.UserSID, Groups: x.Groups, LastSeen: x.LastSeen,
			ExpiresAt: x.ExpiresAt, Source: x.Source} // politika tam adla hesaplanır; RADIUS'ta kullanıcı kuralı eşlenmez
		if d, name, err := s.Effective(r.Context(), x.IP, &sess); err == nil {
			v.PolicyID, v.PolicyName, v.RuleID, v.Reason = d.PolicyID, name, d.RuleID, d.Reason
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "geçersiz IP")
		return
	}
	if err := s.Store.DeleteSession(r.Context(), actorFrom(r.Context()), ip); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- düğümler ----

type nodeDoc struct {
	store.NodeToken
	Connected int `json:"connected_streams"`
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListNodeTokens(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	conn := s.Hub.Connected()
	out := make([]nodeDoc, 0, len(ts))
	for _, t := range ts {
		out = append(out, nodeDoc{t, conn[t.ID]})
	}
	writeJSON(w, 200, out)
}

// createNode yeni düğüm token'ı oluşturur. Token yalnızca bu cevapta döner.
func (s *Server) createNode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	t, plain, err := s.Store.CreateNodeToken(r.Context(), actorFrom(r.Context()), in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		store.NodeToken
		Token string `json:"token"`
		Note  string `json:"note"`
	}{*t, plain, "Bu token bir daha gösterilmeyecek; düğümün token dosyasına kaydedin."})
}

func (s *Server) revokeNode(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.RevokeNodeToken(r.Context(), actorFrom(r.Context()), int32(id)); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Hub.NotifyRevoked(r.Context(), int32(id)); err != nil {
		// Akışlar yine de periyodik denetimle kapanır.
		s.Log.Warn("iptal bildirimi gönderilemedi", "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- audit ----

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	es, err := s.Store.ListAudit(r.Context(), before, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, redactAudit(r.Context(), es))
}
