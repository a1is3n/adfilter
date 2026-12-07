package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

// Durum değişikliği günlüğündeki varlık adları.
const (
	EntitySettings = "settings"
	EntityPolicy   = "policy"
	EntityRule     = "rule"
	EntityCategory = "category"
	EntitySession  = "session"
)

// policyToFilter politikayı merkezi listenin ona uygulanan girdileriyle döner.
func policyToFilter(r dbq.ListPoliciesRow, lc *listCtx) filter.Policy {
	p := filter.Policy{
		ID: uint32(r.ID), Name: r.Name, BlockedCategories: r.Categories,
		SafeSearch: r.Safesearch, AllowlistOnly: r.AllowlistOnly,
		BlockResponse: filter.BlockResponse(r.BlockResponse),
	}
	lc.attach(&p)
	return p
}

func ruleToPolicy(r dbq.Rule) (policy.Rule, error) {
	out := policy.Rule{
		ID: uint32(r.ID), SelectorType: policy.SelectorType(r.SelectorType), Selector: r.Selector,
		SID: r.Sid, PolicyID: uint32(r.PolicyID), Priority: int(r.Priority), Locked: r.Locked,
		Enabled: r.Enabled, Comment: r.Comment,
	}
	var sels []dbSelector
	if err := json.Unmarshal(r.Selectors, &sels); err != nil {
		return out, fmt.Errorf("kural %d seçicileri bozuk: %w", r.ID, err)
	}
	for _, s := range sels {
		out.Selectors = append(out.Selectors, policy.Selector{Type: policy.SelectorType(s.Type), Value: s.Value, SID: s.SID})
	}
	// Önceki API sürümünün yazdığı satır: seçiciler boş ya da tek seçici
	// alanları temsilciyle uyuşmuyor; geçerli olan tek seçici alanlarıdır.
	legacy := policy.Selector{Type: out.SelectorType, Value: out.Selector, SID: out.SID}
	if len(out.Selectors) > 0 && out.Primary() != legacy {
		out.Selectors = nil
	}
	if len(out.Selectors) == 0 {
		out.Selectors = []policy.Selector{legacy}
	}
	var legacySched *policy.Schedule
	if len(r.Schedule) > 0 && string(r.Schedule) != "null" {
		legacySched = &policy.Schedule{}
		if err := json.Unmarshal(r.Schedule, legacySched); err != nil {
			return out, fmt.Errorf("kural %d zamanlaması bozuk: %w", r.ID, err)
		}
	}
	if err := json.Unmarshal(r.Schedules, &out.Schedules); err != nil {
		return out, fmt.Errorf("kural %d zaman aralıkları bozuk: %w", r.ID, err)
	}
	// Önceki API sürümünün yazdığı satır: aralıklar boş ya da ilki schedule
	// ile uyuşmuyor; geçerli olan schedule'dır.
	if len(out.Schedules) > 0 && (legacySched == nil || !sameSchedule(out.Schedules[0], *legacySched)) {
		out.Schedules = nil
	}
	if len(out.Schedules) == 0 && legacySched != nil {
		out.Schedules = []policy.Schedule{*legacySched}
	}
	if len(out.Schedules) == 0 {
		out.Schedules = nil
	}
	return out, nil
}

func sameSchedule(a, b policy.Schedule) bool {
	return a.Start == b.Start && a.End == b.End && slices.Equal(a.Days, b.Days)
}

// dbSelector rules.selectors sütunundaki bir seçicidir.
type dbSelector struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	SID   string `json:"sid"`
}

func categoryMeta(c dbq.Category) state.CategoryMeta {
	return state.CategoryMeta{ID: uint32(c.ID), Name: c.Name, SHA256: c.Sha256, Count: uint32(c.DomainCount),
		BlockResponse: filter.BlockResponse(c.BlockResponse)}
}

func sessionToPolicy(s dbq.Session) (policy.Session, error) {
	out := policy.Session{IP: s.Ip.Unmap(), Username: s.Username, UserSID: s.UserSid, Source: s.Source, LastSeen: s.LastSeen}
	if err := json.Unmarshal(s.Groups, &out.Groups); err != nil {
		return out, fmt.Errorf("oturum %s grupları bozuk: %w", s.Ip, err)
	}
	return out, nil
}

func loadSettings(ctx context.Context, q *dbq.Queries) (state.Settings, error) {
	row, err := q.GetSettings(ctx)
	if err != nil {
		return state.Settings{}, err
	}
	var st state.Settings
	if err := json.Unmarshal(row.Data, &st); err != nil {
		return st, fmt.Errorf("ayarlar bozuk: %w", err)
	}
	if st.ExemptDomains == nil {
		st.ExemptDomains = []string{}
	}
	return st, nil
}

// loadModel tüm durumu okur. withSessions false ise oturumlar yüklenmez.
func loadModel(ctx context.Context, q *dbq.Queries, withSessions bool, now time.Time) (*state.Model, error) {
	m := state.NewModel()
	v, err := q.GetStateVersion(ctx)
	if err != nil {
		return nil, err
	}
	m.Version = uint64(v)
	if m.Settings, err = loadSettings(ctx, q); err != nil {
		return nil, err
	}
	pols, err := q.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	lc, err := loadListCtx(ctx, q, now)
	if err != nil {
		return nil, err
	}
	for _, p := range pols {
		m.Policies[uint32(p.ID)] = policyToFilter(p, lc)
	}
	rules, err := q.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		pr, err := ruleToPolicy(r)
		if err != nil {
			return nil, err
		}
		m.Rules[pr.ID] = pr
	}
	cats, err := q.ListCategories(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range cats {
		m.Categories[uint32(c.ID)] = categoryMeta(c)
	}
	if withSessions {
		sess, err := q.ListSessions(ctx)
		if err != nil {
			return nil, err
		}
		for _, s := range sess {
			ps, err := sessionToPolicy(s)
			if err != nil {
				return nil, err
			}
			m.Sessions[ps.IP] = ps
		}
	}
	return m, nil
}

// readTx tutarlı okuma için REPEATABLE READ, salt okunur bir transaction açar.
func (s *Store) readTx(ctx context.Context, fn func(q *dbq.Queries) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := fn(s.q.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// LoadModel tüm durumu (oturumlar dahil) tutarlı bir anlık görüntü olarak okur.
func (s *Store) LoadModel(ctx context.Context) (*state.Model, error) {
	var m *state.Model
	err := s.readTx(ctx, func(q *dbq.Queries) (err error) {
		m, err = loadModel(ctx, q, true, s.now())
		return err
	})
	return m, err
}

// FullDelta tüm durumu tam snapshot deltası olarak döner.
func FullDelta(m *state.Model) *state.Delta {
	d := &state.Delta{Version: m.Version, Full: true}
	st := m.Settings
	d.Settings = &st
	for _, p := range m.Policies {
		d.Policies = append(d.Policies, p)
	}
	for _, r := range m.Rules {
		d.Rules = append(d.Rules, r)
	}
	for _, c := range m.Categories {
		d.Categories = append(d.Categories, c)
	}
	for _, se := range m.Sessions {
		d.Sessions = append(d.Sessions, se)
	}
	return d
}

// Changes, after sürümünden sonraki değişiklikleri döner. after 0 ise veya
// günlük bu aralığı kapsamıyorsa (budanmış, after ileride vb.) tam snapshot
// döner. after == güncel sürüm ise boş delta döner.
func (s *Store) Changes(ctx context.Context, after uint64) (*state.Delta, error) {
	var d *state.Delta
	err := s.readTx(ctx, func(q *dbq.Queries) error {
		cur, err := q.GetStateVersion(ctx)
		if err != nil {
			return err
		}
		current := uint64(cur)
		if after != 0 && after == current {
			d = &state.Delta{Version: current}
			return nil
		}
		oldest, err := q.OldestChangeVersion(ctx)
		if err != nil {
			return err
		}
		if after == 0 || after > current || oldest == 0 || after+1 < uint64(oldest) {
			m, err := loadModel(ctx, q, true, s.now())
			if err != nil {
				return err
			}
			d = FullDelta(m)
			return nil
		}
		changes, err := q.ChangesSince(ctx, int64(after))
		if err != nil {
			return err
		}
		d, err = buildDelta(ctx, q, current, changes, s.now())
		return err
	})
	return d, err
}

func buildDelta(ctx context.Context, q *dbq.Queries, version uint64, changes []dbq.ChangesSinceRow, now time.Time) (*state.Delta, error) {
	d := &state.Delta{Version: version}
	seen := map[[2]string]bool{}
	var lc *listCtx // politika değişikliği varsa bir kez yüklenir
	for _, c := range changes {
		k := [2]string{c.Entity, c.EntityKey}
		if seen[k] {
			continue
		}
		seen[k] = true
		if c.Entity == EntityPolicy && lc == nil {
			var err error
			if lc, err = loadListCtx(ctx, q, now); err != nil {
				return nil, err
			}
		}
		if err := addToDelta(ctx, q, d, c.Entity, c.EntityKey, lc); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// addToDelta varlığın güncel hâlini deltaya ekler; artık yoksa silinmiş sayar.
func addToDelta(ctx context.Context, q *dbq.Queries, d *state.Delta, entity, key string, lc *listCtx) error {
	gone := func(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
	id64, _ := strconv.ParseUint(key, 10, 32)
	id := uint32(id64)
	switch entity {
	case EntitySettings:
		st, err := loadSettings(ctx, q)
		if err != nil {
			return err
		}
		d.Settings = &st
	case EntityPolicy:
		p, err := q.GetPolicy(ctx, int32(id))
		if gone(err) {
			d.DeletedPolicies = append(d.DeletedPolicies, id)
			return nil
		} else if err != nil {
			return err
		}
		d.Policies = append(d.Policies, policyToFilter(dbq.ListPoliciesRow(p), lc))
	case EntityRule:
		r, err := q.GetRule(ctx, int32(id))
		if gone(err) {
			d.DeletedRules = append(d.DeletedRules, id)
			return nil
		} else if err != nil {
			return err
		}
		pr, err := ruleToPolicy(r)
		if err != nil {
			return err
		}
		d.Rules = append(d.Rules, pr)
	case EntityCategory:
		c, err := q.GetCategory(ctx, int32(id))
		if gone(err) {
			d.DeletedCategories = append(d.DeletedCategories, id)
			return nil
		} else if err != nil {
			return err
		}
		d.Categories = append(d.Categories, categoryMeta(c))
	case EntitySession:
		ip, err := netip.ParseAddr(key)
		if err != nil {
			return fmt.Errorf("değişiklik günlüğünde geçersiz oturum anahtarı %q", key)
		}
		// FOR UPDATE salt okunur transaction'da kullanılamaz; liste üzerinden okunur.
		sess, err := getSession(ctx, q, ip)
		if gone(err) {
			d.DeletedSessions = append(d.DeletedSessions, ip)
			return nil
		} else if err != nil {
			return err
		}
		d.Sessions = append(d.Sessions, sess)
	default:
		return fmt.Errorf("bilinmeyen varlık %q", entity)
	}
	return nil
}
