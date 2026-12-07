package api

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/a1is3n/adfilter/internal/store"
)

// ---- merkezi beyaz/kara liste ----

func (s *Server) listListEntries(w http.ResponseWriter, r *http.Request) {
	es, err := s.Store.ListListEntries(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, es)
}

func (s *Server) getListEntry(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	e, err := s.Store.GetListEntry(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(e.Version))
	writeJSON(w, 200, e)
}

func (s *Server) createListEntry(w http.ResponseWriter, r *http.Request) {
	var in store.ListEntryInput
	if !decode(w, r, &in) {
		return
	}
	a := actorFrom(r.Context())
	e, err := s.Store.CreateListEntry(r.Context(), a, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	LogListChange(s.Log, "create", a.Name, nil, e)
	w.Header().Set("ETag", etag(e.Version))
	w.Header().Set("Location", "/api/v1/lists/"+strconv.Itoa(int(e.ID)))
	writeJSON(w, http.StatusCreated, e)
}

func (s *Server) updateListEntry(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	var in store.ListEntryInput
	if !decode(w, r, &in) {
		return
	}
	a := actorFrom(r.Context())
	before, e, err := s.Store.UpdateListEntry(r.Context(), a, id, in, ver)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	LogListChange(s.Log, "update", a.Name, before, e)
	w.Header().Set("ETag", etag(e.Version))
	writeJSON(w, 200, e)
}

func (s *Server) deleteListEntry(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	a := actorFrom(r.Context())
	before, err := s.Store.DeleteListEntry(r.Context(), a, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	LogListChange(s.Log, "delete", a.Name, before, nil)
	w.WriteHeader(http.StatusNoContent)
}

// LogListChange liste değişikliğini audit'ten ayrı, Graylog'da alarm
// kurulabilecek bir olay olarak loglar (event=list_entry_changed). action:
// create, update, delete, expire. before/after nil olabilir.
func LogListChange(log *slog.Logger, action, actor string, before, after *store.ListEntry) {
	if log == nil {
		return
	}
	e := after
	if e == nil {
		e = before
	}
	if e == nil {
		return
	}
	attrs := []any{"event", "list_entry_changed", "action", action, "actor", actor, "entry_id", e.ID,
		"kind", e.Kind, "domain", e.Domain, "scope", e.ScopeText}
	if e.ExpiresAt != nil {
		attrs = append(attrs, "expires_at", e.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if before != nil && after != nil {
		attrs = append(attrs, "before_kind", before.Kind, "before_domain", before.Domain, "before_scope", before.ScopeText)
	}
	log.Warn("Liste girdisi değişti", attrs...)
}
