package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/policy"
)

// DirectoryUser, bir kullanıcının LDAP'tan son başarıyla okunan kimliğidir.
type DirectoryUser struct {
	Username  string // normalleştirilmiş sAMAccountName
	UserSID   string
	Groups    []policy.Group
	FetchedAt time.Time
}

// SaveDirectoryUser son bilinen kimliği kaydeder; daha yeni bir kayıt varsa
// üzerine yazılmaz.
func (s *Store) SaveDirectoryUser(ctx context.Context, u DirectoryUser) error {
	if u.Groups == nil {
		u.Groups = []policy.Group{}
	}
	g, err := json.Marshal(u.Groups)
	if err != nil {
		return err
	}
	return s.q.UpsertDirectoryUser(ctx, dbq.UpsertDirectoryUserParams{Username: policy.NormalizeUser(u.Username),
		UserSid: u.UserSID, Groups: g, FetchedAt: u.FetchedAt})
}

// GetDirectoryUser son bilinen kimliği döner (yoksa ErrNotFound).
func (s *Store) GetDirectoryUser(ctx context.Context, username string) (DirectoryUser, error) {
	r, err := s.q.GetDirectoryUser(ctx, policy.NormalizeUser(username))
	if err != nil {
		return DirectoryUser{}, mapPgErr(err)
	}
	u := DirectoryUser{Username: r.Username, UserSID: r.UserSid, FetchedAt: r.FetchedAt}
	if err := json.Unmarshal(r.Groups, &u.Groups); err != nil {
		return u, fmt.Errorf("kullanıcı %s grupları bozuk: %w", r.Username, err)
	}
	return u, nil
}

// PruneDirectoryUsers before'dan eski kayıtları siler.
func (s *Store) PruneDirectoryUsers(ctx context.Context, before time.Time) (int64, error) {
	return s.q.DeleteDirectoryUsersBefore(ctx, before)
}
