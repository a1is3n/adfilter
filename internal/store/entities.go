package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

func key(id int32) string { return strconv.Itoa(int(id)) }

// ---- Ayarlar ----

// SettingsDoc ayarların REST gösterimidir.
type SettingsDoc struct {
	state.Settings
	Version   int32     `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	// SystemForwarders Corefile'da yönlendirilen, panelden değiştirilemeyen
	// domainlerdir (salt okunur; PUT'ta gönderilmez).
	SystemForwarders []string `json:"system_forwarders"`
}

// GetSettings ayarları döner.
func (s *Store) GetSettings(ctx context.Context) (*SettingsDoc, error) {
	row, err := s.q.GetSettings(ctx)
	if err != nil {
		return nil, mapPgErr(err)
	}
	st, err := loadSettings(ctx, s.q)
	if err != nil {
		return nil, err
	}
	return &SettingsDoc{Settings: st, Version: row.Version, UpdatedAt: row.UpdatedAt, SystemForwarders: s.systemForwarders()}, nil
}

// UpdateSettings ayarları değiştirir. expectedVersion 0 ise sürüm denetlenmez.
func (s *Store) UpdateSettings(ctx context.Context, a Actor, st state.Settings, expectedVersion int32) (*SettingsDoc, error) {
	var err error
	if st.ExemptDomains == nil {
		st.ExemptDomains = []string{}
	}
	if st.ExemptDomains, err = normalizeDomains("muaf domainler", st.ExemptDomains); err != nil {
		return nil, err
	}
	if st.SessionTTL < 0 || (st.SessionTTL > 0 && st.SessionTTL < 60) || st.SessionTTL > 86400 {
		return nil, invalid("oturum süresi 60-86400 saniye olmalı (0: varsayılan 900)")
	}
	if st.BlockTTL != nil && *st.BlockTTL > 86400 {
		return nil, invalid("engelleme cevabı TTL'i en fazla 86400 saniye olabilir")
	}
	st.Timezone = strings.TrimSpace(st.Timezone)
	if st.Timezone != "" {
		if _, err := time.LoadLocation(st.Timezone); err != nil {
			return nil, invalid("geçersiz saat dilimi: %q", st.Timezone)
		}
	}
	if _, err := state.ParseHosts(st.SharedHosts); err != nil {
		return nil, invalid("paylaşılan makineler: %v", err)
	}
	if st.Upstreams, err = state.NormalizeServers(st.Upstreams); err != nil {
		return nil, invalid("dış DNS sunucuları: %v", err)
	}
	if st.Forwarders, err = s.normalizeForwarders(st.Forwarders); err != nil {
		return nil, err
	}
	st.BlockPageContact = strings.TrimSpace(st.BlockPageContact)
	if c := st.BlockPageContact; c != "" && (!strings.Contains(c, "@") || strings.ContainsAny(c, " \t\r\n<>\"?&") || len(c) > 254) {
		return nil, invalid("erişim talebi adresi geçerli bir e-posta olmalı: %q", c)
	}
	if st.LogRetentionDays < 0 || st.LogRetentionDays > state.MaxLogRetentionDays {
		return nil, invalid("log saklama süresi 1-%d gün olmalı (0: varsayılan %d)", state.MaxLogRetentionDays, state.DefaultLogRetentionDays)
	}
	if st.LogSummaryRetentionDays < 0 || st.LogSummaryRetentionDays > state.MaxLogSummaryRetentionDays {
		return nil, invalid("özet saklama süresi 1-%d gün olmalı (0: varsayılan %d)", state.MaxLogSummaryRetentionDays, state.DefaultLogSummaryRetentionDays)
	}
	st.GELFAddress = strings.TrimSpace(st.GELFAddress)
	if a := st.GELFAddress; a != "" {
		host, port, err := net.SplitHostPort(a)
		if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return nil, invalid("Graylog adresi host:port biçiminde olmalı: %q", a)
		}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	var out *SettingsDoc
	err = s.write(ctx, a, true, func(m *mut) error {
		before, err := loadSettings(ctx, m.q)
		if err != nil {
			return err
		}
		if st.DefaultPolicy != before.DefaultPolicy {
			if _, err := m.q.GetPolicy(ctx, int32(st.DefaultPolicy)); err != nil {
				if mapPgErr(err) == ErrNotFound {
					return invalid("varsayılan politika %d yok", st.DefaultPolicy)
				}
				return err
			}
		}
		row, err := m.q.UpdateSettings(ctx, dbq.UpdateSettingsParams{Data: data, ExpectedVersion: expectedVersion})
		if err != nil {
			return versionErr(err)
		}
		out = &SettingsDoc{Settings: st, Version: row.Version, UpdatedAt: row.UpdatedAt, SystemForwarders: s.systemForwarders()}
		if err := m.audit("update", EntitySettings, "", before, st); err != nil {
			return err
		}
		return m.bump(EntitySettings, "")
	})
	return out, err
}

func (s *Store) systemForwarders() []string { return append([]string{}, s.SystemForwardDomains...) }

// normalizeForwarders koşullu yönlendirmeleri doğrular ve domaine göre sıralar.
func (s *Store) normalizeForwarders(in []state.Forwarder) ([]state.Forwarder, error) {
	out := []state.Forwarder{}
	seen := map[string]bool{}
	for _, f := range in {
		d, err := state.NormalizeForwardDomain(f.Domain)
		if err != nil {
			return nil, invalid("koşullu yönlendirme: %v", err)
		}
		for _, sys := range s.SystemForwardDomains {
			if d == sys || strings.HasSuffix(d, "."+sys) {
				return nil, invalid("koşullu yönlendirme: %s sistem kaydının (%s, Corefile) kapsamında; düğüm bu sorguları zaten AD DNS'e gönderir", d, sys)
			}
		}
		if seen[d] {
			return nil, invalid("koşullu yönlendirme: %s iki kez tanımlı", d)
		}
		seen[d] = true
		srv, err := state.NormalizeServers(f.Servers)
		if err != nil {
			return nil, invalid("koşullu yönlendirme %s: %v", d, err)
		}
		if len(srv) == 0 {
			return nil, invalid("koşullu yönlendirme %s: en az bir DNS sunucusu gerekli", d)
		}
		out = append(out, state.Forwarder{Domain: d, Servers: srv})
	}
	slices.SortFunc(out, func(a, b state.Forwarder) int { return strings.Compare(a.Domain, b.Domain) })
	return out, nil
}

// versionErr, sürüm koşullu UPDATE satır döndürmediğinde çakışma hatası üretir.
func versionErr(err error) error {
	if mapPgErr(err) == ErrNotFound {
		return ErrVersionConflict
	}
	return err
}

// ---- Politikalar ----

// Policy bir politikanın REST gösterimidir.
type Policy struct {
	ID                uint32   `json:"id"`
	Name              string   `json:"name"`
	BlockedCategories []string `json:"blocked_categories"`
	// Whitelist ve Blacklist merkezi listenin bu politikaya uygulanan etkin
	// girdilerinin domainleridir (salt okunur özet; düzenleme /v1/lists).
	Whitelist     []string  `json:"whitelist"`
	Blacklist     []string  `json:"blacklist"`
	SafeSearch    bool      `json:"safesearch"`
	AllowlistOnly bool      `json:"allowlist_only"`
	BlockResponse string    `json:"block_response"`
	IsDefault     bool      `json:"is_default,omitempty"` // yalnızca listede doldurulur
	Version       int32     `json:"version"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func policyDoc(r dbq.ListPoliciesRow, lc *listCtx) Policy {
	allow, block := policyLists(policyToFilter(r, lc))
	return Policy{ID: uint32(r.ID), Name: r.Name, BlockedCategories: r.Categories,
		Whitelist: allow, Blacklist: block, SafeSearch: r.Safesearch, AllowlistOnly: r.AllowlistOnly,
		BlockResponse: r.BlockResponse, Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

// PolicyInput politika oluşturma/güncelleme girdisidir.
type PolicyInput struct {
	Name              string   `json:"name"`
	BlockedCategories []string `json:"blocked_categories"`
	// Whitelist ve Blacklist artık kabul edilmez (boş olmalı); listeler
	// merkezi "Listeler" menüsünden (/v1/lists) yönetilir.
	Whitelist     []string `json:"whitelist,omitempty"`
	Blacklist     []string `json:"blacklist,omitempty"`
	SafeSearch    bool     `json:"safesearch"`
	AllowlistOnly bool     `json:"allowlist_only"`
	BlockResponse string   `json:"block_response"`
}

func (in *PolicyInput) normalize() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return invalid("politika adı boş olamaz")
	}
	if in.BlockResponse == "" {
		in.BlockResponse = string(filter.RespNXDomain)
	}
	if !filter.BlockResponse(in.BlockResponse).Valid() {
		return invalid("geçersiz engelleme cevabı %q (nxdomain, zero_ip, block_page)", in.BlockResponse)
	}
	if len(in.Whitelist) > 0 || len(in.Blacklist) > 0 {
		return invalid("beyaz ve kara liste politikada değil, Listeler menüsünde (/v1/lists) yönetilir")
	}
	cats := make([]string, 0, len(in.BlockedCategories))
	for _, c := range in.BlockedCategories {
		cats = append(cats, strings.ToLower(strings.TrimSpace(c)))
	}
	slices.Sort(cats)
	in.BlockedCategories = slices.Compact(cats)
	return nil
}

// ListPolicies tüm politikaları döner.
func (s *Store) ListPolicies(ctx context.Context) ([]Policy, error) {
	rows, err := s.q.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	st, err := loadSettings(ctx, s.q)
	if err != nil {
		return nil, err
	}
	lc, err := loadListCtx(ctx, s.q, s.now())
	if err != nil {
		return nil, err
	}
	out := make([]Policy, 0, len(rows))
	for _, r := range rows {
		p := policyDoc(r, lc)
		p.IsDefault = p.ID == st.DefaultPolicy
		out = append(out, p)
	}
	return out, nil
}

// GetPolicy tek politikayı döner.
func (s *Store) GetPolicy(ctx context.Context, id uint32) (*Policy, error) {
	return getPolicy(ctx, s.q, id, s.now())
}

func getPolicy(ctx context.Context, q *dbq.Queries, id uint32, now time.Time) (*Policy, error) {
	r, err := q.GetPolicy(ctx, int32(id))
	if err != nil {
		return nil, mapPgErr(err)
	}
	lc, err := loadListCtx(ctx, q, now)
	if err != nil {
		return nil, err
	}
	p := policyDoc(dbq.ListPoliciesRow(r), lc)
	return &p, nil
}

// coScoped, kapsam açıklamasında id'li politikanın adı geçen girdilerin
// diğer politikalarıdır (ad değişince veya politika silinince güncellenir).
func coScoped(lc *listCtx, id uint32) []uint32 {
	var out []uint32
	for _, e := range lc.entries {
		if e.Scope == ScopePolicies && slices.Contains(e.PolicyIds, int32(id)) {
			for _, p := range e.PolicyIds {
				if uint32(p) != id {
					out = append(out, uint32(p))
				}
			}
		}
	}
	return out
}

func setPolicyCategories(m *mut, id int32, cats []string) error {
	if err := m.q.ClearPolicyCategories(m.ctx, id); err != nil {
		return err
	}
	for _, c := range cats {
		n, err := m.q.AddPolicyCategory(m.ctx, dbq.AddPolicyCategoryParams{PolicyID: id, CategoryName: c})
		if err != nil {
			return err
		}
		if n == 0 {
			return invalid("bilinmeyen kategori %q", c)
		}
	}
	return nil
}

// CreatePolicy yeni politika oluşturur.
func (s *Store) CreatePolicy(ctx context.Context, a Actor, in PolicyInput) (*Policy, error) {
	if err := in.normalize(); err != nil {
		return nil, err
	}
	var out *Policy
	err := s.write(ctx, a, true, func(m *mut) error {
		id, err := m.q.CreatePolicy(ctx, dbq.CreatePolicyParams{Name: in.Name, BlockResponse: in.BlockResponse,
			Safesearch: in.SafeSearch, AllowlistOnly: in.AllowlistOnly})
		if err != nil {
			return err
		}
		if err := setPolicyCategories(m, id, in.BlockedCategories); err != nil {
			return err
		}
		if out, err = getPolicy(ctx, m.q, uint32(id), m.now); err != nil {
			return err
		}
		if err := m.audit("create", EntityPolicy, key(id), nil, out); err != nil {
			return err
		}
		return m.bump(EntityPolicy, key(id))
	})
	return out, err
}

// UpdatePolicy politikayı günceller. expectedVersion 0 ise sürüm denetlenmez.
func (s *Store) UpdatePolicy(ctx context.Context, a Actor, id uint32, in PolicyInput, expectedVersion int32) (*Policy, error) {
	if err := in.normalize(); err != nil {
		return nil, err
	}
	var out *Policy
	err := s.write(ctx, a, true, func(m *mut) error {
		before, err := getPolicy(ctx, m.q, id, m.now)
		if err != nil {
			return err
		}
		n, err := m.q.UpdatePolicy(ctx, dbq.UpdatePolicyParams{ID: int32(id), Name: in.Name,
			BlockResponse: in.BlockResponse, Safesearch: in.SafeSearch, AllowlistOnly: in.AllowlistOnly,
			ExpectedVersion: expectedVersion})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrVersionConflict
		}
		if err := setPolicyCategories(m, int32(id), in.BlockedCategories); err != nil {
			return err
		}
		if out, err = getPolicy(ctx, m.q, id, m.now); err != nil {
			return err
		}
		if err := m.audit("update", EntityPolicy, key(int32(id)), before, out); err != nil {
			return err
		}
		var others []uint32
		if before.Name != out.Name {
			lc, err := loadListCtx(ctx, m.q, m.now)
			if err != nil {
				return err
			}
			others = coScoped(lc, id)
		}
		return m.bumpPolicies([]uint32{id}, others)
	})
	return out, err
}

// DeletePolicy politikayı siler. Kurallar veya varsayılan politika olarak
// kullanılıyorsa ConflictError döner.
func (s *Store) DeletePolicy(ctx context.Context, a Actor, id uint32) error {
	return s.write(ctx, a, true, func(m *mut) error {
		before, err := getPolicy(ctx, m.q, id, m.now)
		if err != nil {
			return err
		}
		refs, err := m.q.PolicyRuleRefs(ctx, int32(id))
		if err != nil {
			return err
		}
		if len(refs) > 0 {
			return &ConflictError{fmt.Sprintf("politika %d şu kurallarda kullanılıyor: %v", id, refs)}
		}
		st, err := loadSettings(ctx, m.q)
		if err != nil {
			return err
		}
		if st.DefaultPolicy == id {
			return &ConflictError{fmt.Sprintf("politika %d varsayılan politika; önce ayarlardan değiştirin", id)}
		}
		lc, err := loadListCtx(ctx, m.q, m.now)
		if err != nil {
			return err
		}
		others := coScoped(lc, id)
		if _, err := m.q.DeletePolicy(ctx, int32(id)); err != nil {
			return err
		}
		if err := m.audit("delete", EntityPolicy, key(int32(id)), before, nil); err != nil {
			return err
		}
		// Yalnızca bu politikaya uygulanan liste girdileri de silinir.
		orphans, err := m.q.OrphanListEntries(ctx)
		if err != nil {
			return err
		}
		for _, oid := range orphans {
			e, err := lc.find(uint32(oid))
			if err != nil {
				return err
			}
			if _, err := m.q.DeleteListEntry(ctx, oid); err != nil {
				return err
			}
			if err := m.audit("delete", EntityListEntry, key(oid), e, nil); err != nil {
				return err
			}
		}
		return m.bumpPolicies([]uint32{id}, others)
	})
}

// ---- Kurallar ----

// RuleSelector bir kural seçicisinin REST gösterimidir.
type RuleSelector struct {
	Type     string `json:"type"`
	Selector string `json:"selector"`
	SID      string `json:"sid"`
	// AlsoIn aynı seçicinin (aynı kişi, grup veya ağ) geçtiği diğer
	// kurallardır; yalnızca uyarı içindir.
	AlsoIn []uint32 `json:"also_in,omitempty"`
}

// Rule bir kuralın REST gösterimidir. Type, Selector ve SID temsilci
// seçicidir (ilk; kilitli kuralda ilk ip/subnet): eski istemciler için.
type Rule struct {
	ID        uint32         `json:"id"`
	Type      string         `json:"type"`
	Selector  string         `json:"selector"`
	SID       string         `json:"sid"`
	Selectors []RuleSelector `json:"selectors"`
	PolicyID  uint32         `json:"policy_id"`
	Priority  int            `json:"priority"`
	Locked    bool           `json:"locked"`
	Enabled   bool           `json:"enabled"`
	// Schedule ilk zaman aralığıdır (eski istemciler için); Schedules hepsi.
	Schedule  *policy.ScheduleText  `json:"schedule"`
	Schedules []policy.ScheduleText `json:"schedules"`
	Comment   string                `json:"comment"`
	Version   int32                 `json:"version"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func ruleDoc(r dbq.Rule) (Rule, error) {
	pr, err := ruleToPolicy(r)
	if err != nil {
		return Rule{}, err
	}
	d := Rule{ID: pr.ID, Type: r.SelectorType, Selector: r.Selector, SID: r.Sid, PolicyID: pr.PolicyID,
		Priority: pr.Priority, Locked: r.Locked, Enabled: r.Enabled, Schedules: []policy.ScheduleText{},
		Comment: r.Comment, Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	for i := range pr.Schedules {
		d.Schedules = append(d.Schedules, *pr.Schedules[i].Text())
	}
	if len(d.Schedules) > 0 {
		d.Schedule = &d.Schedules[0]
	}
	for _, s := range pr.Selectors {
		d.Selectors = append(d.Selectors, RuleSelector{Type: string(s.Type), Selector: s.Value, SID: s.SID})
	}
	return d, nil
}

// markOverlaps her seçicinin AlsoIn alanını tüm kurallara (all) göre doldurur.
func markOverlaps(docs []*Rule, all []dbq.Rule) error {
	where := map[string][]uint32{}
	for _, r := range all {
		pr, err := ruleToPolicy(r)
		if err != nil {
			return err
		}
		for _, s := range pr.Selectors {
			if k := policy.SelectorKey(s); k != "" && !slices.Contains(where[k], pr.ID) {
				where[k] = append(where[k], pr.ID)
			}
		}
	}
	for _, d := range docs {
		for i := range d.Selectors {
			s := &d.Selectors[i]
			s.AlsoIn = nil
			for _, id := range where[policy.SelectorKey(policy.Selector{Type: policy.SelectorType(s.Type), Value: s.Selector, SID: s.SID})] {
				if id != d.ID {
					s.AlsoIn = append(s.AlsoIn, id)
				}
			}
		}
	}
	return nil
}

func (m *mut) markOverlaps(ctx context.Context, d *Rule) error {
	all, err := m.q.ListRules(ctx)
	if err != nil {
		return err
	}
	return markOverlaps([]*Rule{d}, all)
}

// RuleSelectorInput kural girdisindeki bir seçicidir.
type RuleSelectorInput struct {
	Type     string `json:"type"`
	Selector string `json:"selector"`
	SID      string `json:"sid"`
}

// RuleInput kural oluşturma/güncelleme girdisidir. Selectors boşsa Type,
// Selector ve SID tek seçicidir (eski gövde); doluysa bu üçü yok sayılır.
type RuleInput struct {
	Type      string              `json:"type"`
	Selector  string              `json:"selector"`
	SID       string              `json:"sid"`
	Selectors []RuleSelectorInput `json:"selectors"`
	PolicyID  uint32              `json:"policy_id"`
	Priority  *int                `json:"priority"` // oluştururken nil => sona ekle
	Locked    bool                `json:"locked"`
	Enabled   *bool               `json:"enabled"` // nil => true
	// Schedules kuralın zaman aralıklarıdır (nil değilse geçerlidir; [] =>
	// zamanlama yok). nil ise Schedule tek aralıktır (eski gövde).
	Schedules []policy.ScheduleText `json:"schedules"`
	Schedule  *policy.ScheduleText  `json:"schedule"`
	Comment   string                `json:"comment"`
}

// toParams girdiyi doğrular ve normalleştirir.
func (in *RuleInput) toParams(priority int) (dbq.CreateRuleParams, error) {
	r := policy.Rule{ID: 1, PolicyID: in.PolicyID, Priority: priority, Locked: in.Locked,
		Enabled: in.Enabled == nil || *in.Enabled}
	sels := in.Selectors
	if len(sels) == 0 {
		sels = []RuleSelectorInput{{Type: in.Type, Selector: in.Selector, SID: in.SID}}
	}
	for _, s := range sels {
		r.Selectors = append(r.Selectors, policy.Selector{Type: policy.SelectorType(strings.TrimSpace(s.Type)),
			Value: strings.TrimSpace(s.Selector), SID: policy.NormalizeSID(s.SID)})
	}
	scheds := in.Schedules
	if scheds == nil && in.Schedule != nil {
		scheds = []policy.ScheduleText{*in.Schedule}
	}
	for i := range scheds {
		sch, err := scheds[i].Parse()
		if err != nil {
			if len(scheds) > 1 {
				return dbq.CreateRuleParams{}, invalid("zaman aralığı %d: %v", i+1, err)
			}
			return dbq.CreateRuleParams{}, invalid("zamanlama: %v", err)
		}
		r.Schedules = append(r.Schedules, *sch)
	}
	if err := policy.ValidateRule(&r); err != nil {
		return dbq.CreateRuleParams{}, invalid("%v", err)
	}
	dbSels := make([]dbSelector, len(r.Selectors))
	for i := range r.Selectors {
		s := &r.Selectors[i]
		if s.Type == policy.SelectorIP || s.Type == policy.SelectorSubnet {
			p, _ := policy.ParseNetSelector(s.Type, s.Value)
			if s.Type == policy.SelectorIP {
				s.Value = p.Addr().String()
			} else {
				s.Value = p.String()
			}
		}
		dbSels[i] = dbSelector{Type: string(s.Type), Value: s.Value, SID: s.SID}
	}
	selJSON, _ := json.Marshal(dbSels)
	// schedule ilk aralığın kopyasıdır (önceki API sürümü için); NULL => yok.
	var sched json.RawMessage
	if len(r.Schedules) > 0 {
		sched, _ = json.Marshal(r.Schedules[0])
	}
	scheds2 := r.Schedules
	if scheds2 == nil {
		scheds2 = []policy.Schedule{}
	}
	schedsJSON, _ := json.Marshal(scheds2)
	pri := r.Primary()
	return dbq.CreateRuleParams{SelectorType: string(pri.Type), Selector: pri.Value, Sid: pri.SID, Selectors: selJSON,
		PolicyID: int32(r.PolicyID), Priority: int32(priority), Locked: r.Locked, Enabled: r.Enabled,
		Schedule: sched, Schedules: schedsJSON, Comment: strings.TrimSpace(in.Comment)}, nil
}

// ListRules kuralları öncelik sırasıyla ve sıralama için ETag ile döner.
func (s *Store) ListRules(ctx context.Context) ([]Rule, string, error) {
	rows, err := s.q.ListRules(ctx)
	if err != nil {
		return nil, "", err
	}
	out := make([]Rule, 0, len(rows))
	ptrs := make([]*Rule, 0, len(rows))
	for _, r := range rows {
		d, err := ruleDoc(r)
		if err != nil {
			return nil, "", err
		}
		out = append(out, d)
	}
	for i := range out {
		ptrs = append(ptrs, &out[i])
	}
	if err := markOverlaps(ptrs, rows); err != nil {
		return nil, "", err
	}
	return out, rulesETag(rows), nil
}

// rulesETag kural kümesinin (id, öncelik, sürüm) özetidir; herhangi bir kural
// eklendiğinde, silindiğinde veya değiştiğinde değişir.
func rulesETag(rows []dbq.Rule) string {
	h := sha256.New()
	for _, r := range rows {
		fmt.Fprintf(h, "%d:%d:%d;", r.ID, r.Priority, r.Version)
	}
	return `"r-` + hex.EncodeToString(h.Sum(nil))[:24] + `"`
}

// GetRule tek kuralı döner.
func (s *Store) GetRule(ctx context.Context, id uint32) (*Rule, error) {
	r, err := s.q.GetRule(ctx, int32(id))
	if err != nil {
		return nil, mapPgErr(err)
	}
	d, err := ruleDoc(r)
	if err != nil {
		return nil, err
	}
	all, err := s.q.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	return &d, markOverlaps([]*Rule{&d}, all)
}

// CreateRule yeni kural oluşturur. Öncelik verilmezse sona eklenir.
func (s *Store) CreateRule(ctx context.Context, a Actor, in RuleInput) (*Rule, error) {
	var out *Rule
	err := s.write(ctx, a, true, func(m *mut) error {
		prio := 0
		if in.Priority != nil {
			prio = *in.Priority
		} else {
			if err := m.q.LockRules(ctx); err != nil {
				return err
			}
			max, err := m.q.MaxRulePriority(ctx)
			if err != nil {
				return err
			}
			prio = int(max) + 10
		}
		p, err := in.toParams(prio)
		if err != nil {
			return err
		}
		r, err := m.q.CreateRule(ctx, p)
		if err != nil {
			return err
		}
		d, err := ruleDoc(r)
		if err != nil {
			return err
		}
		out = &d
		if err := m.audit("create", EntityRule, key(r.ID), nil, out); err != nil {
			return err
		}
		if err := m.markOverlaps(ctx, out); err != nil { // yanıt için; audit'e girmez
			return err
		}
		return m.bump(EntityRule, key(r.ID))
	})
	return out, err
}

// UpdateRule kuralı günceller. Öncelik verilmezse korunur.
func (s *Store) UpdateRule(ctx context.Context, a Actor, id uint32, in RuleInput, expectedVersion int32) (*Rule, error) {
	var out *Rule
	err := s.write(ctx, a, true, func(m *mut) error {
		cur, err := m.q.GetRule(ctx, int32(id))
		if err != nil {
			return err
		}
		before, err := ruleDoc(cur)
		if err != nil {
			return err
		}
		prio := int(cur.Priority)
		if in.Priority != nil {
			prio = *in.Priority
		}
		p, err := in.toParams(prio)
		if err != nil {
			return err
		}
		r, err := m.q.UpdateRule(ctx, dbq.UpdateRuleParams{ID: int32(id), ExpectedVersion: expectedVersion,
			SelectorType: p.SelectorType, Selector: p.Selector, Sid: p.Sid, Selectors: p.Selectors, PolicyID: p.PolicyID,
			Priority: p.Priority, Locked: p.Locked, Enabled: p.Enabled, Schedule: p.Schedule, Schedules: p.Schedules, Comment: p.Comment})
		if err != nil {
			return versionErr(err)
		}
		d, err := ruleDoc(r)
		if err != nil {
			return err
		}
		out = &d
		if err := m.audit("update", EntityRule, key(r.ID), before, out); err != nil {
			return err
		}
		if err := m.markOverlaps(ctx, out); err != nil { // yanıt için; audit'e girmez
			return err
		}
		return m.bump(EntityRule, key(r.ID))
	})
	return out, err
}

// DeleteRule kuralı siler.
func (s *Store) DeleteRule(ctx context.Context, a Actor, id uint32) error {
	return s.write(ctx, a, false, func(m *mut) error {
		cur, err := m.q.GetRule(ctx, int32(id))
		if err != nil {
			return err
		}
		before, err := ruleDoc(cur)
		if err != nil {
			return err
		}
		if _, err := m.q.DeleteRule(ctx, int32(id)); err != nil {
			return err
		}
		if err := m.audit("delete", EntityRule, key(int32(id)), before, nil); err != nil {
			return err
		}
		return m.bump(EntityRule, key(int32(id)))
	})
}

// ReorderRules kuralların önceliğini ids sırasına göre 10, 20, 30… olarak
// yeniden yazar. ids tüm kuralları tam bir kez içermelidir. ifMatch, sıralamanın
// dayandığı ListRules ETag'idir; kural kümesi o zamandan beri değiştiyse
// ErrVersionConflict döner.
func (s *Store) ReorderRules(ctx context.Context, a Actor, ids []uint32, ifMatch string) ([]Rule, string, error) {
	if ifMatch == "" {
		return nil, "", ErrPreconditionNeed
	}
	err := s.write(ctx, a, false, func(m *mut) error {
		if err := m.q.LockRules(ctx); err != nil {
			return err
		}
		rows, err := m.q.ListRules(ctx)
		if err != nil {
			return err
		}
		if rulesETag(rows) != ifMatch {
			return ErrVersionConflict
		}
		if len(ids) != len(rows) {
			return invalid("sıralama tüm kuralları içermeli (%d kural var, %d gönderildi)", len(rows), len(ids))
		}
		exists := map[uint32]bool{}
		before := make([]uint32, 0, len(rows))
		for _, r := range rows {
			exists[uint32(r.ID)] = true
			before = append(before, uint32(r.ID))
		}
		seen := map[uint32]bool{}
		for _, id := range ids {
			if !exists[id] || seen[id] {
				return invalid("sıralamada bilinmeyen veya tekrarlanan kural %d", id)
			}
			seen[id] = true
		}
		for i, id := range ids {
			n, err := m.q.SetRulePriority(ctx, dbq.SetRulePriorityParams{ID: int32(id), Priority: int32((i + 1) * 10)})
			if err != nil {
				return err
			}
			if n > 0 {
				if err := m.bump(EntityRule, key(int32(id))); err != nil {
					return err
				}
			}
		}
		return m.audit("reorder", EntityRule, "", before, ids)
	})
	if err != nil {
		return nil, "", err
	}
	return s.ListRules(ctx)
}

// ---- Kategoriler ----

// Category bir kategorinin REST gösterimidir.
type Category struct {
	ID          uint32 `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Builtin     bool   `json:"builtin"`
	SHA256      string `json:"sha256"`
	DomainCount int    `json:"domain_count"`
	// BlockResponse kategori bazında engelleme cevabı; boş => politikadaki.
	BlockResponse string     `json:"block_response"`
	ListUpdatedAt *time.Time `json:"list_updated_at"`
	Version       int32      `json:"version"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func categoryDoc(c dbq.Category) Category {
	return Category{ID: uint32(c.ID), Name: c.Name, Description: c.Description, Builtin: c.Builtin,
		SHA256: c.Sha256, DomainCount: int(c.DomainCount), BlockResponse: c.BlockResponse, ListUpdatedAt: c.ListUpdatedAt,
		Version: c.Version, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
}

// ListCategories tüm kategorileri döner.
func (s *Store) ListCategories(ctx context.Context) ([]Category, error) {
	rows, err := s.q.ListCategories(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Category, 0, len(rows))
	for _, r := range rows {
		out = append(out, categoryDoc(r))
	}
	return out, nil
}

// GetCategory tek kategoriyi döner.
func (s *Store) GetCategory(ctx context.Context, id uint32) (*Category, error) {
	c, err := s.q.GetCategory(ctx, int32(id))
	if err != nil {
		return nil, mapPgErr(err)
	}
	d := categoryDoc(c)
	return &d, nil
}

// GetCategoryByName adıyla kategoriyi döner.
func (s *Store) GetCategoryByName(ctx context.Context, name string) (*Category, error) {
	c, err := s.q.GetCategoryByName(ctx, name)
	if err != nil {
		return nil, mapPgErr(err)
	}
	d := categoryDoc(c)
	return &d, nil
}

// CreateCategory boş listeli yeni kategori oluşturur. Ad sonradan değiştirilemez
// (politikalar ve düğümler kategoriye adıyla başvurur). Düğümlerin indeksi en
// fazla domain.MaxCategories kategori tutar; sınır yazarken denetlenir, yoksa
// snapshot derlenemez ve hiçbir düğüm yeni sürümü uygulayamaz.
func (s *Store) CreateCategory(ctx context.Context, a Actor, name, description string, builtin bool) (*Category, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	var out *Category
	err := s.write(ctx, a, false, func(m *mut) error {
		existing, err := m.q.ListCategories(ctx)
		if err != nil {
			return err
		}
		b := state.NewIndexBuilder() // yerleşik kategoriler de indekste yer tutar
		for _, c := range existing {
			if _, err := b.Category(c.Name); err != nil {
				return invalid("%v", err)
			}
		}
		if _, err := b.Category(name); err != nil {
			return invalid("%v", err)
		}
		c, err := m.q.CreateCategory(ctx, dbq.CreateCategoryParams{Name: name, Description: strings.TrimSpace(description), Builtin: builtin})
		if err != nil {
			return err
		}
		d := categoryDoc(c)
		out = &d
		if err := m.audit("create", EntityCategory, key(c.ID), nil, out); err != nil {
			return err
		}
		return m.bump(EntityCategory, key(c.ID))
	})
	return out, err
}

// UpdateCategoryDescription kategorinin açıklamasını değiştirir. Açıklama
// düğümlere gönderilmediğinden durum sürümü artmaz.
func (s *Store) UpdateCategoryDescription(ctx context.Context, a Actor, id uint32, description string, expectedVersion int32) (*Category, error) {
	var out *Category
	err := s.write(ctx, a, false, func(m *mut) error {
		before, err := m.q.GetCategory(ctx, int32(id))
		if err != nil {
			return err
		}
		c, err := m.q.UpdateCategoryDescription(ctx, dbq.UpdateCategoryDescriptionParams{
			ID: int32(id), Description: strings.TrimSpace(description), ExpectedVersion: expectedVersion})
		if err != nil {
			return versionErr(err)
		}
		d := categoryDoc(c)
		out = &d
		return m.audit("update", EntityCategory, key(c.ID), categoryDoc(before), out)
	})
	return out, err
}

// SetCategoryList kategorinin liste özetini ve domain sayısını kaydeder.
// Liste içeriği blob deposuna önceden yazılmış olmalıdır. Özet değişmediyse
// hiçbir şey yapılmaz.
func (s *Store) SetCategoryList(ctx context.Context, a Actor, id uint32, sha string, count int) (*Category, error) {
	var out *Category
	err := s.write(ctx, a, false, func(m *mut) error {
		before, err := m.q.GetCategory(ctx, int32(id))
		if err != nil {
			return err
		}
		if before.Sha256 == sha {
			d := categoryDoc(before)
			out = &d
			return nil
		}
		c, err := m.q.SetCategoryList(ctx, dbq.SetCategoryListParams{ID: int32(id), Sha256: sha, DomainCount: int32(count)})
		if err != nil {
			return err
		}
		d := categoryDoc(c)
		out = &d
		type listInfo struct {
			SHA256 string `json:"sha256"`
			Count  int32  `json:"domain_count"`
		}
		if err := m.audit("update_list", EntityCategory, key(c.ID),
			listInfo{before.Sha256, before.DomainCount}, listInfo{c.Sha256, c.DomainCount}); err != nil {
			return err
		}
		return m.bump(EntityCategory, key(c.ID))
	})
	return out, err
}

// DeleteCategory kategoriyi siler. Yerleşik kategoriler ve politikalarda
// kullanılan kategoriler silinemez.
func (s *Store) DeleteCategory(ctx context.Context, a Actor, id uint32) error {
	return s.write(ctx, a, false, func(m *mut) error {
		c, err := m.q.GetCategory(ctx, int32(id))
		if err != nil {
			return err
		}
		if c.Builtin {
			return &ConflictError{"yerleşik kategori silinemez"}
		}
		refs, err := m.q.CategoryPolicyRefs(ctx, int32(id))
		if err != nil {
			return err
		}
		if len(refs) > 0 {
			return &ConflictError{fmt.Sprintf("kategori şu politikalarda kullanılıyor: %v", refs)}
		}
		if _, err := m.q.DeleteCategory(ctx, int32(id)); err != nil {
			return err
		}
		if err := m.audit("delete", EntityCategory, key(c.ID), categoryDoc(c), nil); err != nil {
			return err
		}
		return m.bump(EntityCategory, key(c.ID))
	})
}

// CategoryHashes kullanılan tüm liste özetlerini döner (blob temizliği için).
func (s *Store) CategoryHashes(ctx context.Context) (map[string]bool, error) {
	hs, err := s.q.CategoryHashes(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, h := range hs {
		out[h] = true
	}
	return out, nil
}

// ---- Audit ----

// AuditEntry audit kaydıdır.
type AuditEntry struct {
	ID         int64           `json:"id"`
	Time       time.Time       `json:"ts"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	Entity     string          `json:"entity"`
	EntityKey  string          `json:"entity_key"`
	Before     json.RawMessage `json:"before,omitempty"`
	After      json.RawMessage `json:"after,omitempty"`
	RemoteAddr string          `json:"remote_addr"`
}

// RecordAudit durumu değiştirmeyen bir işlemi (ör. sorgu logu araması) audit
// log'a yazar. data "after" sütununa JSON olarak yazılır.
func (s *Store) RecordAudit(ctx context.Context, a Actor, action, entity, key string, data any) error {
	var b json.RawMessage
	if data != nil {
		var err error
		if b, err = json.Marshal(data); err != nil {
			return err
		}
	}
	if err := s.q.InsertAudit(ctx, dbq.InsertAuditParams{Actor: a.Name, Action: action, Entity: entity, EntityKey: key,
		After: b, RemoteAddr: a.RemoteAddr}); err != nil {
		return err
	}
	s.emitAudit(AuditEvent{Actor: a.Name, RemoteAddr: a.RemoteAddr, Action: action, Entity: entity, Key: key})
	return nil
}

// ListAudit en yeni kayıtları döner; beforeID > 0 ise o kayıttan eskileri.
func (s *Store) ListAudit(ctx context.Context, beforeID int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.q.ListAudit(ctx, dbq.ListAuditParams{BeforeID: beforeID, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]AuditEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, AuditEntry{ID: r.ID, Time: r.Ts, Actor: r.Actor, Action: r.Action, Entity: r.Entity,
			EntityKey: r.EntityKey, Before: r.Before, After: r.After, RemoteAddr: r.RemoteAddr})
	}
	return out, nil
}
