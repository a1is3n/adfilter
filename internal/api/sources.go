package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/updater"
)

// ListUpdater blocklist güncelleyicisidir (*updater.Updater).
type ListUpdater interface {
	Trigger()
	Approve(ctx context.Context, a store.Actor, id uint32) (*store.Source, error)
}

// listSources: GET /api/v1/sources
func (s *Server) listSources(w http.ResponseWriter, r *http.Request) {
	srcs, err := s.Store.ListSources(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"sources": srcs, "updater_enabled": s.Updater != nil})
}

// createSource: POST /api/v1/sources {kind, category, url?, interval_seconds?}
// UT1 için yalnızca kategori adı yeterlidir (ör. "forums").
func (s *Server) createSource(w http.ResponseWriter, r *http.Request) {
	var in store.SourceInput
	if !decode(w, r, &in) {
		return
	}
	src, err := s.Store.CreateSource(r.Context(), actorFrom(r.Context()), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.Updater != nil {
		s.Updater.Trigger()
	}
	writeJSON(w, http.StatusCreated, src)
}

// updateSource: PUT /api/v1/sources/{id} {url?, interval_seconds?, enabled?}
func (s *Server) updateSource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ver, ok := ifMatchVersion(w, r)
	if !ok {
		return
	}
	var in store.SourceInput
	if !decode(w, r, &in) {
		return
	}
	if in.Kind != "" || in.Category != "" {
		writeErr(w, http.StatusBadRequest, "kaynağın türü ve kategorisi değiştirilemez")
		return
	}
	src, err := s.Store.UpdateSource(r.Context(), actorFrom(r.Context()), id, in, ver)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, src)
}

// deleteSource: DELETE /api/v1/sources/{id} — kategori ve son listesi kalır.
func (s *Server) deleteSource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteSource(r.Context(), actorFrom(r.Context()), id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// refreshSource: POST /api/v1/sources/{id}/refresh — bir sonraki turu beklemeden günceller.
func (s *Server) refreshSource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if s.Updater == nil {
		writeErr(w, http.StatusServiceUnavailable, "güncelleyici kapalı (updater.enabled)")
		return
	}
	if _, err := s.Store.GetSource(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.Store.RequestSourceRefresh(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r.Context(), actorFrom(r.Context()), "refresh", store.EntitySource, keyOf(id), nil)
	s.Updater.Trigger()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// approveSource: POST /api/v1/sources/{id}/approve — domain sayısı büyük
// düştüğü için bekletilen listeyi "yine de uygula". Audit'e yazılır.
func (s *Server) approveSource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if s.Updater == nil {
		writeErr(w, http.StatusServiceUnavailable, "güncelleyici kapalı (updater.enabled)")
		return
	}
	src, err := s.Updater.Approve(r.Context(), actorFrom(r.Context()), id)
	if errors.Is(err, updater.ErrNotPending) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, src)
}

func keyOf(id uint32) string { return strconv.FormatUint(uint64(id), 10) }
