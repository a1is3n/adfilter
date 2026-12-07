package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

// Session oturumun REST gösterimidir.
type Session struct {
	IP        netip.Addr     `json:"ip"`
	Username  string         `json:"username"`
	UserSID   string         `json:"user_sid"`
	Groups    []policy.Group `json:"groups"`
	Source    string         `json:"source"`
	LastSeen  time.Time      `json:"last_seen"`
	ExpiresAt time.Time      `json:"expires_at"`
	CreatedAt time.Time      `json:"created_at"`
}

func getSession(ctx context.Context, q *dbq.Queries, ip netip.Addr) (policy.Session, error) {
	s, err := q.GetSession(ctx, ip.Unmap())
	if err != nil {
		return policy.Session{}, err
	}
	return sessionToPolicy(s)
}

// ListSessions süresi dolmamış oturumları döner.
func (s *Store) ListSessions(ctx context.Context, now time.Time) ([]Session, error) {
	st, err := loadSettings(ctx, s.q)
	if err != nil {
		return nil, err
	}
	ttl := st.SessionTTLDuration()
	rows, err := s.q.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(rows))
	for _, r := range rows {
		sess, ok, err := restSession(r, ttl, now)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, sess)
		}
	}
	return out, nil
}

// SessionAt ip'deki süresi dolmamış oturumu döner; yoksa ok=false. Tek satır
// okur; kimlik doğrulamasız engelleme sayfası için ListSessions'tan ucuzdur.
func (s *Store) SessionAt(ctx context.Context, ip netip.Addr, now time.Time) (sess Session, ok bool, err error) {
	st, err := loadSettings(ctx, s.q)
	if err != nil {
		return Session{}, false, err
	}
	row, err := s.q.GetSession(ctx, ip.Unmap())
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, false, nil
	} else if err != nil {
		return Session{}, false, err
	}
	return restSession(row, st.SessionTTLDuration(), now)
}

func restSession(r dbq.Session, ttl time.Duration, now time.Time) (Session, bool, error) {
	ps, err := sessionToPolicy(r)
	if err != nil {
		return Session{}, false, err
	}
	exp := r.LastSeen.Add(ttl)
	if !now.Before(exp) {
		return Session{}, false, nil
	}
	return Session{IP: ps.IP, Username: ps.Username, UserSID: ps.UserSID, Groups: ps.Groups,
		Source: r.Source, LastSeen: r.LastSeen, ExpiresAt: exp, CreatedAt: r.CreatedAt}, true, nil
}

// UpsertSession bir IP'deki oturumu kaydeder (aynı IP'deki eski kaydı ezer).
// Kullanıcı veya gruplar değiştiyse ya da oturum yeniyse durum sürümü artar ve
// changed=true döner. Yalnızca last_seen değiştiyse sürüm artmaz; çağıran bu
// durumda Touch ile düğümlere toplu bildirim yapar.
func (s *Store) UpsertSession(ctx context.Context, sess policy.Session, source string) (changed bool, err error) {
	sess.IP = sess.IP.Unmap()
	if err := state.ValidateSession(&sess); err != nil {
		return false, invalid("%v", err)
	}
	if sess.Groups == nil {
		sess.Groups = []policy.Group{}
	}
	groups, err := json.Marshal(sess.Groups)
	if err != nil {
		return false, err
	}
	err = s.write(ctx, Actor{Name: "system:" + source}, false, func(m *mut) error {
		cur, err := m.q.GetSessionForUpdate(ctx, sess.IP)
		if err == nil {
			old, err := sessionToPolicy(cur)
			if err != nil {
				return err
			}
			changed = old.Username != sess.Username || old.UserSID != sess.UserSID || !slices.Equal(old.Groups, sess.Groups)
		} else if mapPgErr(err) == ErrNotFound {
			changed = true
		} else {
			return err
		}
		if err := m.q.UpsertSession(ctx, dbq.UpsertSessionParams{Ip: sess.IP, Username: sess.Username,
			UserSid: sess.UserSID, Groups: groups, Source: source, LastSeen: sess.LastSeen}); err != nil {
			return err
		}
		if changed {
			return m.bump(EntitySession, sess.IP.String())
		}
		return nil
	})
	return changed, err
}

// TouchSessions oturumların last_seen değerlerini toplu günceller; durum
// sürümü artmaz.
func (s *Store) TouchSessions(ctx context.Context, touches []state.Touch) error {
	if len(touches) == 0 {
		return nil
	}
	p := dbq.TouchSessionsParams{}
	for _, t := range touches {
		p.Ips = append(p.Ips, t.IP.Unmap())
		p.Times = append(p.Times, t.LastSeen)
	}
	return s.q.TouchSessions(ctx, p)
}

// DeleteSession bir oturumu elle düşürür.
func (s *Store) DeleteSession(ctx context.Context, a Actor, ip netip.Addr) error {
	ip = ip.Unmap()
	return s.write(ctx, a, false, func(m *mut) error {
		cur, err := getSession(ctx, m.q, ip)
		if err != nil {
			return err
		}
		if _, err := m.q.DeleteSession(ctx, ip); err != nil {
			return err
		}
		if err := m.audit("delete", EntitySession, ip.String(), cur, nil); err != nil {
			return err
		}
		return m.bump(EntitySession, ip.String())
	})
}

// ErrNotOwner, oturumun isteği yapan kullanıcıya ait olmadığını belirtir.
var ErrNotOwner = errors.New("bu IP'deki oturum başka bir kullanıcıya ait")

// SameUser iki kimliğin aynı kullanıcı olup olmadığını döner: iki tarafta da
// SID varsa SID, yoksa normalleştirilmiş kullanıcı adı karşılaştırılır.
func SameUser(sidA, userA, sidB, userB string) bool {
	if sidA != "" && sidB != "" {
		return policy.NormalizeSID(sidA) == policy.NormalizeSID(sidB)
	}
	return policy.NormalizeUser(userA) == policy.NormalizeUser(userB)
}

// DeleteOwnSession, kullanıcının kendi oturumunu kapatmasıdır (logoff): ip'deki
// oturum yalnızca aynı kullanıcıya aitse silinir. Oturum yoksa ErrNotFound,
// başkasına aitse ErrNotOwner döner.
func (s *Store) DeleteOwnSession(ctx context.Context, ip netip.Addr, username, userSID, source string) error {
	ip = ip.Unmap()
	return s.write(ctx, Actor{Name: "system:" + source}, false, func(m *mut) error {
		cur, err := m.q.GetSessionForUpdate(ctx, ip)
		if err != nil {
			return err
		}
		if !SameUser(cur.UserSid, cur.Username, userSID, username) {
			return ErrNotOwner
		}
		if _, err := m.q.DeleteSession(ctx, ip); err != nil {
			return err
		}
		return m.bump(EntitySession, ip.String())
	})
}

// ExpireSessions last_seen'i before'dan eski oturumları siler. Düğümler süreyi
// kendileri hesapladığından bu yalnızca tablo temizliğidir; yine de silinen
// her oturum için sürüm artar ki düğüm modelleri de temizlensin.
func (s *Store) ExpireSessions(ctx context.Context, before time.Time) (int, error) {
	var n int
	err := s.write(ctx, Actor{Name: "system:expire"}, false, func(m *mut) error {
		ips, err := m.q.DeleteSessionsBefore(ctx, before)
		if err != nil {
			return err
		}
		n = len(ips)
		for _, ip := range ips {
			if err := m.bump(EntitySession, ip.Unmap().String()); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

// PruneAudit before'dan eski denetim kayıtlarını siler (saklama süresi).
func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int64, error) {
	return s.q.PruneAudit(ctx, before)
}

// PruneChanges, before'dan eski değişiklik günlüğü kayıtlarını siler. Bu
// noktadan eski sürümdeki düğümler yeniden bağlandığında tam snapshot alır.
func (s *Store) PruneChanges(ctx context.Context, before time.Time) (int64, error) {
	return s.q.PruneChanges(ctx, before)
}
