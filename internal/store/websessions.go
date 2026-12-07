package store

import (
	"context"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
)

// WebSession bir web arayüzü oturumudur (kimliğin yalnızca özeti saklanır).
type WebSession = dbq.WebSession

// CreateWebSession oturumu kaydeder; created_at, last_seen ve checked_at now olur.
func (s *Store) CreateWebSession(ctx context.Context, ws WebSession) error {
	return s.q.CreateWebSession(ctx, dbq.CreateWebSessionParams{
		IDHash: ws.IDHash, Username: ws.Username, UserSid: ws.UserSid, DisplayName: ws.DisplayName,
		Permissions: ws.Permissions, Method: ws.Method, CsrfToken: ws.CsrfToken, RemoteAddr: ws.RemoteAddr,
		UserAgent: ws.UserAgent, CreatedAt: ws.CreatedAt, ExpiresAt: ws.ExpiresAt,
	})
}

// GetWebSession oturumu döner; yoksa ErrNotFound.
func (s *Store) GetWebSession(ctx context.Context, idHash []byte) (WebSession, error) {
	ws, err := s.q.GetWebSession(ctx, idHash)
	return ws, mapPgErr(err)
}

// TouchWebSession son etkinlik zamanını günceller.
func (s *Store) TouchWebSession(ctx context.Context, idHash []byte, t time.Time) error {
	return s.q.TouchWebSession(ctx, dbq.TouchWebSessionParams{IDHash: idHash, LastSeen: t})
}

// RecheckWebSession grup denetiminden sonra yetkileri günceller.
func (s *Store) RecheckWebSession(ctx context.Context, idHash []byte, perms []string, display string, t time.Time) error {
	return s.q.RecheckWebSession(ctx, dbq.RecheckWebSessionParams{IDHash: idHash, Permissions: perms,
		DisplayName: display, CheckedAt: t})
}

// DeleteWebSession oturumu siler; silindiyse true döner.
func (s *Store) DeleteWebSession(ctx context.Context, idHash []byte) (bool, error) {
	n, err := s.q.DeleteWebSession(ctx, idHash)
	return n > 0, err
}

// ListWebSessions geçerli oturumları (mutlak süresi dolmamış ve idleSince'ten
// sonra etkin) döner.
func (s *Store) ListWebSessions(ctx context.Context, now, idleSince time.Time) ([]WebSession, error) {
	return s.q.ListWebSessions(ctx, dbq.ListWebSessionsParams{ExpiresAt: now, LastSeen: idleSince})
}

// PruneWebSessions süresi dolmuş oturumları siler.
func (s *Store) PruneWebSessions(ctx context.Context, now, idleBefore time.Time) (int64, error) {
	return s.q.PruneWebSessions(ctx, dbq.PruneWebSessionsParams{ExpiresAt: now, LastSeen: idleBefore})
}
