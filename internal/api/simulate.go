package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/identity"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/trace"
)

// simulator, DNS düğümleriyle aynı derleyici ve karar fonksiyonunu kullanır.
// Derlenen snapshot durum sürümü değişene kadar cache'lenir.
type simulator struct {
	store *store.Store
	lists state.ListSource
	// Eksik listeler (Server.ListMissing / ListsMissing).
	onMissing    func(category, sha string, err error)
	missingCount func(n int)

	mu       sync.Mutex
	compiler state.Compiler
	version  uint64
	snap     *engine.Snapshot

	// Kategori listeleri olmadan derlenen snapshot (yalnızca kurallar,
	// politikalar ve ayarlar). Heartbeat cevabındaki politika adı listelere
	// bağlı değildir; böylece açılışta veya liste güncellemesinden sonra
	// kategori indeksinin (milyonlarca domain) kurulmasını beklemez.
	pmu      sync.Mutex
	pversion uint64
	psnap    *engine.Snapshot
}

func (s *simulator) snapshot(ctx context.Context) (*engine.Snapshot, error) {
	v, err := s.store.Version(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Eksik liste varken sürüm aynı olsa da yeniden denenir (derleyici indeksi
	// en fazla 30 sn'de bir yeniden kurar): liste yeniden indirilince kullanılır.
	if s.snap != nil && s.version == v && len(s.compiler.Missing()) == 0 {
		return s.snap, nil
	}
	m, err := s.store.LoadModel(ctx)
	if err != nil {
		return nil, err
	}
	s.compiler.Lists = s.lists
	s.compiler.OnMissing = s.onMissing
	snap, _, err := s.compiler.Build(m, time.Now()) // atlanan kayıtları uyarı denetimi bildirir
	if err != nil {
		return nil, err
	}
	if s.missingCount != nil {
		s.missingCount(len(s.compiler.Missing()))
	}
	s.snap, s.version = snap, m.Version
	return snap, nil
}

// policySnapshot kategori listeleri olmadan derlenmiş snapshot'ı döner;
// durum sürümü değişene kadar cache'lenir. Kategoriler yalnızca adlarıyla
// indekse girer (listeler okunmaz), kurallar ve politikalar düğümlerdekiyle
// aynı derlenir.
func (s *simulator) policySnapshot(ctx context.Context) (*engine.Snapshot, error) {
	v, err := s.store.Version(ctx)
	if err != nil {
		return nil, err
	}
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.psnap != nil && s.pversion == v {
		return s.psnap, nil
	}
	// Oturum değişiklikleri de sürümü artırır: yeni oturum açan heartbeat'ten
	// sonraki istek yeniden derler (listesiz, ms düzeyinde).
	defer trace.Since(ctx, "policy_snapshot", time.Now())
	m, err := s.store.LoadModel(ctx)
	if err != nil {
		return nil, err
	}
	var c state.Compiler // Lists nil: listeler okunmaz, eksik sayılmaz
	snap, _, err := c.Build(m, time.Now())
	if err != nil {
		return nil, err
	}
	s.psnap, s.pversion = snap, m.Version
	return snap, nil
}

// Effective, ip'ye sess oturumuyla (nil olabilir) sorgu gelseydi uygulanacak
// politika kararını ve politikanın adını döner. Heartbeat cevabı için
// kullanılır; DNS düğümleriyle aynı çözümleyiciyi kullanır. Karar domain'e
// bağlı olmadığından kategori listeleri gerekmez.
func (s *Server) Effective(ctx context.Context, ip netip.Addr, sess *policy.Session) (policy.Decision, string, error) {
	snap, err := s.sim.policySnapshot(ctx)
	if err != nil {
		return policy.Decision{}, "", err
	}
	now := time.Now()
	if sess != nil {
		c := *sess
		c.ExpiresAt = now.Add(time.Minute)
		sess = &c
	}
	d := policy.Resolve(ip, sess, snap.Rules, now)
	name := ""
	if p := snap.Policies[d.PolicyID]; p != nil {
		name = p.Name
	}
	return d, name, nil
}

// activeRange kuralın birden çok zaman aralığı varsa t anında tutanı döner.
func (s *Server) activeRange(ctx context.Context, id uint32, t time.Time, loc *time.Location) *policy.ScheduleText {
	rule, err := s.Store.GetRule(ctx, id)
	if err != nil || len(rule.Schedules) < 2 {
		return nil
	}
	for i := range rule.Schedules {
		if sch, err := rule.Schedules[i].Parse(); err == nil && sch.ActiveAt(t, loc) {
			return &rule.Schedules[i]
		}
	}
	return nil
}

type simRequest struct {
	IP       string         `json:"ip"`
	Domain   string         `json:"domain"`
	Username string         `json:"username"` // boşsa IP'deki gerçek oturum kullanılır
	UserSID  string         `json:"user_sid"`
	Groups   []policy.Group `json:"groups"`
	Time     *time.Time     `json:"time"` // boşsa şimdi (zamanlamalı kurallar için)
}

type simResponse struct {
	Version     uint64   `json:"version"`
	Domain      string   `json:"domain"`
	Exempt      bool     `json:"exempt"`
	ExemptMatch string   `json:"exempt_match,omitempty"`
	Forwarded   []string `json:"forwarded,omitempty"` // koşullu yönlendirmenin sunucuları
	Action      string   `json:"action"`
	RuleID      uint32   `json:"rule_id"`
	Selector    string   `json:"selector,omitempty"` // kuralın eşleşen seçicisi ("group:IT")
	// Kural birden çok zaman aralığı taşıyorsa o an tutan aralık.
	ScheduleRange *policy.ScheduleText `json:"schedule_range,omitempty"`
	Policy        *simPolicy           `json:"policy"`
	ReasonCode    string               `json:"reason_code,omitempty"`
	Reason        string               `json:"reason,omitempty"`
	MatchKind     string               `json:"match_kind,omitempty"`
	Category      string               `json:"category,omitempty"`
	Matched       string               `json:"matched,omitempty"`
	ListEntry     *simEntry            `json:"list_entry,omitempty"` // kararı veren merkezi liste girdisi
	BlockResponse string               `json:"block_response,omitempty"`
	Explanation   string               `json:"explanation"`
	Session       simSession           `json:"session"`
	Note          string               `json:"note"`
}

type simEntry struct {
	ID    uint32 `json:"id"`
	Scope string `json:"scope"`
}

type simPolicy struct {
	ID   uint32 `json:"id"`
	Name string `json:"name"`
}

type simSession struct {
	Source   string         `json:"source"` // simulated | active | none
	Username string         `json:"username,omitempty"`
	Groups   []policy.Group `json:"groups,omitempty"`
	// RADIUS oturumunda Username maskelidir (people.go).
	DisplayName string `json:"display_name,omitempty"`
	Person      int64  `json:"person,omitempty"`
}

// simulate: POST /api/v1/simulate — verilen IP, (opsiyonel) kullanıcı ve domain
// için hangi kuralın ve politikanın uygulanacağını ve nedenini döner.
func (s *Server) simulate(w http.ResponseWriter, r *http.Request) {
	var in simRequest
	if !decode(w, r, &in) {
		return
	}
	ip, err := netip.ParseAddr(in.IP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "geçersiz IP")
		return
	}
	ip = ip.Unmap()
	qname, ok := domain.Normalize(in.Domain)
	if !ok {
		writeErr(w, http.StatusBadRequest, "geçersiz domain")
		return
	}
	now := time.Now()
	if in.Time != nil {
		now = *in.Time
	}
	snap, err := s.sim.snapshot(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// KVKK: kullanıcı adı veya SID ile simülasyon, kişinin dizindeki gruplarını ve
	// kişiye özel kuralın sonucunu gösterir; yalnızca view yetkisi kullanıcı
	// seçicilerini de görmez (redactRules ile aynı sınır). IP ile simülasyon serbesttir.
	if (in.Username != "" || in.UserSID != "") && !canSeeUserRules(r.Context()) {
		writeErr(w, http.StatusForbidden, "kullanıcı belirterek simülasyon için manage veya logs yetkisi gerekir")
		return
	}
	var sess *policy.Session
	radiusUser := "" // IP'deki RADIUS kişisinin tam adı; açıklamalarda maskelenir
	out := simResponse{Version: snap.Version, Domain: qname, Session: simSession{Source: "none"},
		Note: "CNAME zinciri simülasyonda denetlenmez; gerçek sorguda upstream cevabındaki CNAME'ler de kontrol edilir."}
	if in.Username != "" && len(in.Groups) == 0 && in.UserSID == "" && s.Identities != nil {
		// Gruplar verilmediyse kullanıcının gerçek grupları dizinden okunur.
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		id, err := s.Identities.Lookup(ctx, in.Username)
		cancel()
		if err == nil {
			in.Username, in.UserSID, in.Groups = id.Username, id.SID, id.Groups
		} else if !errors.Is(err, identity.ErrUnknownUser) {
			s.Log.Warn("simülasyon: kullanıcının grupları okunamadı", "user", in.Username, "err", err)
		}
	}
	if in.Username != "" {
		sess = &policy.Session{IP: ip, Username: in.Username, UserSID: in.UserSID, Groups: in.Groups, ExpiresAt: now.Add(time.Hour)}
		if err := state.ValidateSession(sess); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		out.Session = simSession{Source: "simulated", Username: in.Username, Groups: in.Groups}
	} else {
		active, err := s.Store.ListSessions(r.Context(), now)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, a := range active {
			if a.IP == ip {
				sess = &policy.Session{IP: ip, Username: a.Username, UserSID: a.UserSID, Groups: a.Groups, Source: a.Source,
					ExpiresAt: a.ExpiresAt}
				out.Session = simSession{Source: "active", Username: a.Username, Groups: a.Groups}
				if a.Source == store.SourceRadius {
					ps, err := s.people(r.Context(), []string{a.Username})
					if err != nil {
						s.fail(w, r, err)
						return
					}
					out.Session.Username, out.Session.DisplayName, out.Session.Person = maskPerson(ps, a.Username)
					out.Session.Username = store.MaskUsername(a.Username) // kişi kaydı yoksa da
					radiusUser = a.Username
				}
				if !canSeeUsers(r.Context()) { // KVKK: IP'deki kişi yalnızca logs yetkisine
					out.Session = simSession{Source: "active", Username: Hidden}
				}
			}
		}
	}

	res := snap.DecideWithSession(ip, sess, qname, now)
	out.Exempt, out.Forwarded = res.Exempt, res.Forwarded
	if res.Exempt {
		out.ExemptMatch = res.Matched
	}
	out.Action = res.Verdict.Action.String()
	out.Explanation = res.Explanation()
	if !res.Exempt {
		out.RuleID = res.Decision.RuleID
		out.Selector = redactSelector(r.Context(), res.Decision.Selector)
		if res.Decision.RuleID != 0 {
			out.ScheduleRange = s.activeRange(r.Context(), res.Decision.RuleID, now, snap.Rules.Location())
		}
		out.ReasonCode, out.Reason = string(res.Decision.Code), res.Decision.Reason
		out.MatchKind, out.Category, out.Matched = string(res.Verdict.Kind), res.Verdict.Category, res.Verdict.Matched
		out.BlockResponse = string(res.Verdict.Response)
		if e := res.Verdict.Entry; e != nil {
			out.ListEntry = &simEntry{ID: e.ID, Scope: e.Scope}
		}
		if res.Policy != nil {
			out.Policy = &simPolicy{res.Policy.ID, res.Policy.Name}
		}
	}
	// KVKK: aktif oturumun kullanıcısı ve grubu gizlendiyse açıklamalarda da
	// geçmesin ("Kullanıcıya özel kural (ahmet)").
	if out.Session.Username == Hidden && sess != nil {
		for _, name := range []string{sess.Username, res.Decision.Group} {
			if name != "" {
				out.Reason = strings.ReplaceAll(out.Reason, name, Hidden)
				out.Explanation = strings.ReplaceAll(out.Explanation, name, Hidden)
			}
		}
	}
	if radiusUser != "" && out.Session.Username != Hidden {
		out.Reason = strings.ReplaceAll(out.Reason, radiusUser, out.Session.Username)
		out.Explanation = strings.ReplaceAll(out.Explanation, radiusUser, out.Session.Username)
	}
	writeJSON(w, 200, out)
}
