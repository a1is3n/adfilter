package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/filter"
)

// EntityListEntry merkezi liste girdilerinin audit varlık adıdır. Düğümlere
// girdiler politikaların içinde gider; değişiklik etkilenen politikaları
// günceller.
const EntityListEntry = "list_entry"

// Liste girdisi tipleri ve kapsamları (list_entries.kind/scope).
const (
	ListAllow = "allow"
	ListBlock = "block"

	ScopeAll                    = "all"
	ScopeAllExceptAllowlistOnly = "all_except_allowlist_only"
	ScopePolicies               = "policies"
)

// MaxListNote liste girdisi notunun en fazla uzunluğudur (karakter).
const MaxListNote = 500

// ListEntry merkezi beyaz/kara liste girdisinin REST gösterimidir.
type ListEntry struct {
	ID        uint32     `json:"id"`
	Kind      string     `json:"kind"` // allow, block
	Domain    string     `json:"domain"`
	Scope     string     `json:"scope"`      // all, all_except_allowlist_only, policies
	PolicyIDs []uint32   `json:"policy_ids"` // yalnızca scope=policies
	ScopeText string     `json:"scope_text"` // "tüm politikalar", "Pilot, Kisitli"
	Note      string     `json:"note"`
	CreatedBy string     `json:"created_by"`
	ExpiresAt *time.Time `json:"expires_at"`
	// Expired: süresi doldu, snapshot'tan düştü (kayıt silinene kadar görünür).
	Expired   bool      `json:"expired"`
	Version   int32     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListEntryInput liste girdisi oluşturma/güncelleme girdisidir.
type ListEntryInput struct {
	Kind      string     `json:"kind"`
	Domain    string     `json:"domain"`
	Scope     string     `json:"scope"` // boş => all
	PolicyIDs []uint32   `json:"policy_ids"`
	Note      string     `json:"note"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (in *ListEntryInput) normalize(now time.Time) error {
	in.Kind = strings.TrimSpace(in.Kind)
	if in.Kind != ListAllow && in.Kind != ListBlock {
		return invalid("liste tipi allow (beyaz) veya block (kara) olmalı: %q", in.Kind)
	}
	d, ok := domain.ParseListEntry(in.Domain)
	if !ok || strings.ContainsAny(in.Domain, "#!") {
		return invalid("geçersiz domain: %q", in.Domain)
	}
	in.Domain = d
	if in.Scope == "" {
		in.Scope = ScopeAll
	}
	switch in.Scope {
	case ScopeAll, ScopeAllExceptAllowlistOnly:
		if len(in.PolicyIDs) > 0 {
			return invalid("politika seçimi yalnızca kapsam %q ile kullanılır", ScopePolicies)
		}
		in.PolicyIDs = nil
	case ScopePolicies:
		ids := slices.Clone(in.PolicyIDs)
		slices.Sort(ids)
		in.PolicyIDs = slices.Compact(ids)
		if len(in.PolicyIDs) == 0 {
			return invalid("en az bir politika seçilmeli")
		}
	default:
		return invalid("geçersiz kapsam %q (all, all_except_allowlist_only, policies)", in.Scope)
	}
	in.Note = strings.TrimSpace(in.Note)
	if len([]rune(in.Note)) > MaxListNote {
		return invalid("not en fazla %d karakter olabilir", MaxListNote)
	}
	if in.ExpiresAt != nil {
		if !in.ExpiresAt.After(now) {
			return invalid("bitiş tarihi gelecekte olmalı")
		}
		t := in.ExpiresAt.UTC().Truncate(time.Second)
		in.ExpiresAt = &t
	}
	return nil
}

// listCtx girdilerin politikalara uygulanması için gerekenlerdir.
type listCtx struct {
	entries []dbq.ListListEntriesRow
	names   map[uint32]string
	now     time.Time
}

func loadListCtx(ctx context.Context, q *dbq.Queries, now time.Time) (*listCtx, error) {
	entries, err := q.ListListEntries(ctx)
	if err != nil {
		return nil, err
	}
	pols, err := q.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	lc := &listCtx{entries: entries, names: map[uint32]string{}, now: now}
	for _, p := range pols {
		lc.names[uint32(p.ID)] = p.Name
	}
	return lc, nil
}

func entryActive(e dbq.ListListEntriesRow, now time.Time) bool {
	return !e.Expired && (e.ExpiresAt == nil || e.ExpiresAt.After(now))
}

func policyIDs(ids []int32) []uint32 {
	out := make([]uint32, len(ids))
	for i, id := range ids {
		out[i] = uint32(id)
	}
	return out
}

// scopeText kapsamın panelde ve simülasyonda gösterilen açıklamasıdır.
func (lc *listCtx) scopeText(scope string, ids []uint32) string {
	switch scope {
	case ScopeAll:
		return "tüm politikalar"
	case ScopeAllExceptAllowlistOnly:
		return "tüm politikalar, yalnızca beyaz liste hariç"
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		if n, ok := lc.names[id]; ok {
			names = append(names, n)
		} else {
			names = append(names, fmt.Sprintf("#%d", id))
		}
	}
	return strings.Join(names, ", ")
}

// applies girdinin politikaya uygulanıp uygulanmadığını ve kapsam
// genişliğini döner.
func applies(e dbq.ListListEntriesRow, id uint32, allowlistOnly bool) (uint32, bool) {
	switch e.Scope {
	case ScopeAll:
		return filter.WidthAll, true
	case ScopeAllExceptAllowlistOnly:
		return filter.WidthAllExceptAllowlistOnly, !allowlistOnly
	}
	return uint32(len(e.PolicyIds)), slices.Contains(e.PolicyIds, int32(id))
}

// attach politikaya uygulanan etkin girdileri ekler.
func (lc *listCtx) attach(p *filter.Policy) {
	p.Entries = nil
	for _, e := range lc.entries {
		if !entryActive(e, lc.now) {
			continue
		}
		w, ok := applies(e, p.ID, p.AllowlistOnly)
		if !ok {
			continue
		}
		p.Entries = append(p.Entries, filter.ListEntry{ID: uint32(e.ID), Allow: e.Kind == ListAllow, Domain: e.Domain,
			Width: w, Scope: lc.scopeText(e.Scope, policyIDs(e.PolicyIds))})
	}
}

// affected girdinin uygulandığı (veya kapsam açıklamasında adı geçen)
// politikalardır; dinamik kapsamlarda tümü.
func (lc *listCtx) affected(scope string, ids []uint32) []uint32 {
	if scope == ScopePolicies {
		return ids
	}
	out := make([]uint32, 0, len(lc.names))
	for id := range lc.names {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (lc *listCtx) doc(e dbq.ListListEntriesRow) ListEntry {
	ids := policyIDs(e.PolicyIds)
	return ListEntry{ID: uint32(e.ID), Kind: e.Kind, Domain: e.Domain, Scope: e.Scope, PolicyIDs: ids,
		ScopeText: lc.scopeText(e.Scope, ids), Note: e.Note, CreatedBy: e.CreatedBy, ExpiresAt: e.ExpiresAt,
		Expired: e.Expired || (e.ExpiresAt != nil && !e.ExpiresAt.After(lc.now)), Version: e.Version,
		CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt}
}

// bumpPolicies politikaları değişiklik günlüğüne ekler (düğümler yeni
// girdileri alır).
func (m *mut) bumpPolicies(ids ...[]uint32) error {
	seen := map[uint32]bool{}
	for _, l := range ids {
		for _, id := range l {
			if seen[id] {
				continue
			}
			seen[id] = true
			if err := m.bump(EntityPolicy, key(int32(id))); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListListEntries tüm girdileri (süresi dolanlar dahil) döner.
func (s *Store) ListListEntries(ctx context.Context) ([]ListEntry, error) {
	lc, err := loadListCtx(ctx, s.q, s.now())
	if err != nil {
		return nil, err
	}
	out := make([]ListEntry, 0, len(lc.entries))
	for _, e := range lc.entries {
		out = append(out, lc.doc(e))
	}
	return out, nil
}

// GetListEntry tek girdiyi döner.
func (s *Store) GetListEntry(ctx context.Context, id uint32) (*ListEntry, error) {
	lc, err := loadListCtx(ctx, s.q, s.now())
	if err != nil {
		return nil, err
	}
	return lc.find(id)
}

func (lc *listCtx) find(id uint32) (*ListEntry, error) {
	for _, e := range lc.entries {
		if uint32(e.ID) == id {
			d := lc.doc(e)
			return &d, nil
		}
	}
	return nil, ErrNotFound
}

// check girdinin politikalarını ve aynı kapsamdaki tekrarları denetler.
func (lc *listCtx) check(in ListEntryInput, self uint32) error {
	for _, id := range in.PolicyIDs {
		if _, ok := lc.names[id]; !ok {
			return invalid("politika %d yok", id)
		}
	}
	for _, e := range lc.entries {
		if uint32(e.ID) == self || !entryActive(e, lc.now) || e.Domain != in.Domain || e.Scope != in.Scope ||
			!slices.Equal(policyIDs(e.PolicyIds), in.PolicyIDs) {
			continue
		}
		if e.Kind == in.Kind {
			return &ConflictError{fmt.Sprintf("aynı girdi zaten var (#%d)", e.ID)}
		}
		return &ConflictError{fmt.Sprintf("%s aynı kapsamda %s listesinde (#%d); önce onu silin veya kapsamı değiştirin",
			in.Domain, kindText(e.Kind), e.ID)}
	}
	return nil
}

func kindText(kind string) string {
	if kind == ListAllow {
		return "beyaz"
	}
	return "kara"
}

func setEntryPolicies(m *mut, id int32, ids []uint32) error {
	if err := m.q.ClearListEntryPolicies(m.ctx, id); err != nil {
		return err
	}
	for _, p := range ids {
		if err := m.q.AddListEntryPolicy(m.ctx, dbq.AddListEntryPolicyParams{EntryID: id, PolicyID: int32(p)}); err != nil {
			return err
		}
	}
	return nil
}

// CreateListEntry yeni girdi ekler.
func (s *Store) CreateListEntry(ctx context.Context, a Actor, in ListEntryInput) (*ListEntry, error) {
	now := s.now()
	if err := in.normalize(now); err != nil {
		return nil, err
	}
	var out *ListEntry
	err := s.write(ctx, a, true, func(m *mut) error {
		lc, err := loadListCtx(ctx, m.q, now)
		if err != nil {
			return err
		}
		if err := lc.check(in, 0); err != nil {
			return err
		}
		id, err := m.q.CreateListEntry(ctx, dbq.CreateListEntryParams{Kind: in.Kind, Domain: in.Domain, Scope: in.Scope,
			Note: in.Note, CreatedBy: a.Name, ExpiresAt: in.ExpiresAt})
		if err != nil {
			return err
		}
		if err := setEntryPolicies(m, id, in.PolicyIDs); err != nil {
			return err
		}
		if lc, err = loadListCtx(ctx, m.q, now); err != nil {
			return err
		}
		if out, err = lc.find(uint32(id)); err != nil {
			return err
		}
		if err := m.audit("create", EntityListEntry, key(id), nil, out); err != nil {
			return err
		}
		return m.bumpPolicies(lc.affected(in.Scope, in.PolicyIDs))
	})
	return out, err
}

// UpdateListEntry girdiyi günceller; süresi dolmuş bir girdi yeni bir bitiş
// tarihiyle (veya süresiz) yeniden etkinleşir. expectedVersion 0 ise sürüm
// denetlenmez. Dönen ilk değer önceki hâldir (olay logu için).
func (s *Store) UpdateListEntry(ctx context.Context, a Actor, id uint32, in ListEntryInput, expectedVersion int32) (before, out *ListEntry, err error) {
	now := s.now()
	if err := in.normalize(now); err != nil {
		return nil, nil, err
	}
	err = s.write(ctx, a, true, func(m *mut) error {
		lc, err := loadListCtx(ctx, m.q, now)
		if err != nil {
			return err
		}
		if before, err = lc.find(id); err != nil {
			return err
		}
		if err := lc.check(in, id); err != nil {
			return err
		}
		n, err := m.q.UpdateListEntry(ctx, dbq.UpdateListEntryParams{ID: int32(id), Kind: in.Kind, Domain: in.Domain,
			Scope: in.Scope, Note: in.Note, ExpiresAt: in.ExpiresAt, ExpectedVersion: expectedVersion})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrVersionConflict
		}
		if err := setEntryPolicies(m, int32(id), in.PolicyIDs); err != nil {
			return err
		}
		if lc, err = loadListCtx(ctx, m.q, now); err != nil {
			return err
		}
		if out, err = lc.find(id); err != nil {
			return err
		}
		if err := m.audit("update", EntityListEntry, key(int32(id)), before, out); err != nil {
			return err
		}
		return m.bumpPolicies(lc.affected(before.Scope, before.PolicyIDs), lc.affected(in.Scope, in.PolicyIDs))
	})
	return before, out, err
}

// DeleteListEntry girdiyi siler ve silinen hâli döner.
func (s *Store) DeleteListEntry(ctx context.Context, a Actor, id uint32) (*ListEntry, error) {
	var before *ListEntry
	err := s.write(ctx, a, true, func(m *mut) error {
		lc, err := loadListCtx(ctx, m.q, s.now())
		if err != nil {
			return err
		}
		if before, err = lc.find(id); err != nil {
			return err
		}
		if _, err := m.q.DeleteListEntry(ctx, int32(id)); err != nil {
			return err
		}
		if err := m.audit("delete", EntityListEntry, key(int32(id)), before, nil); err != nil {
			return err
		}
		return m.bumpPolicies(lc.affected(before.Scope, before.PolicyIDs))
	})
	return before, err
}

// ExpireListEntries süresi dolan girdileri işaretler: snapshot'tan düşerler
// (etkilenen politikalar günlüğe eklenir) ve audit'e "expire" yazılır.
// İşaretlenen girdileri döner (Graylog olayı için).
func (s *Store) ExpireListEntries(ctx context.Context) ([]ListEntry, error) {
	now := s.now()
	var out []ListEntry
	err := s.write(ctx, Actor{Name: "system"}, false, func(m *mut) error {
		ids, err := m.q.ExpireListEntries(ctx, now)
		if err != nil || len(ids) == 0 {
			return err
		}
		lc, err := loadListCtx(ctx, m.q, now)
		if err != nil {
			return err
		}
		var bump [][]uint32
		for _, id := range ids {
			e, err := lc.find(uint32(id))
			if err != nil {
				return err
			}
			if err := m.audit("expire", EntityListEntry, key(id), nil, e); err != nil {
				return err
			}
			out = append(out, *e)
			bump = append(bump, lc.affected(e.Scope, e.PolicyIDs))
		}
		return m.bumpPolicies(bump...)
	})
	return out, err
}

// policyLists politikanın etkin girdilerinin domainleridir (REST özeti).
func policyLists(p filter.Policy) (allow, block []string) {
	allow, block = []string{}, []string{}
	for _, e := range p.Entries {
		if e.Allow {
			allow = append(allow, e.Domain)
		} else {
			block = append(block, e.Domain)
		}
	}
	return allow, block
}
