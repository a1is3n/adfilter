package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
)

// Düğüm token biçimi: "adfn_<id>_<43 karakter base64url gizli değer>".
// Veritabanında yalnızca tüm token'ın SHA-256 özeti saklanır. Token yüksek
// entropili rastgele değer olduğundan yavaş özet fonksiyonu gerekmez.
const nodeTokenPrefix = "adfn_"

// ErrUnauthenticated geçersiz, bilinmeyen veya iptal edilmiş token için döner.
var ErrUnauthenticated = errors.New("geçersiz veya iptal edilmiş düğüm token'ı")

// NodeToken bir düğüm token kaydıdır (gizli değer hariç).
type NodeToken struct {
	ID          int32      `json:"id"`
	Name        string     `json:"name"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	LastSeenAt  *time.Time `json:"last_seen_at"`
	LastVersion int64      `json:"last_version"`
	LastAddr    string     `json:"last_addr"`
}

func nodeTokenDoc(t dbq.NodeToken) NodeToken {
	return NodeToken{ID: t.ID, Name: t.Name, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt,
		RevokedAt: t.RevokedAt, LastSeenAt: t.LastSeenAt, LastVersion: t.LastVersion, LastAddr: t.LastAddr}
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// CreateNodeToken yeni bir düğüm token'ı oluşturur. Düz token yalnızca burada
// döner; bir daha elde edilemez.
func (s *Store) CreateNodeToken(ctx context.Context, a Actor, name string) (*NodeToken, string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", err
	}
	var out *NodeToken
	var plain string
	err := s.write(ctx, a, false, func(m *mut) error {
		// ID token'ın parçası olduğundan önce boş özetle eklenip sonra güncellenir.
		t, err := m.q.CreateNodeToken(ctx, dbq.CreateNodeTokenParams{Name: strings.TrimSpace(name),
			TokenHash: make([]byte, 32), CreatedBy: a.Name})
		if err != nil {
			return err
		}
		plain = fmt.Sprintf("%s%d_%s", nodeTokenPrefix, t.ID, base64.RawURLEncoding.EncodeToString(secret))
		if err := m.q.SetNodeTokenHash(ctx, dbq.SetNodeTokenHashParams{ID: t.ID, TokenHash: hashToken(plain)}); err != nil {
			return err
		}
		d := nodeTokenDoc(t)
		out = &d
		return m.audit("create", "node_token", key(t.ID), nil, out)
	})
	if err != nil {
		return nil, "", err
	}
	return out, plain, nil
}

// ListNodeTokens tüm düğüm token kayıtlarını döner.
func (s *Store) ListNodeTokens(ctx context.Context) ([]NodeToken, error) {
	rows, err := s.q.ListNodeTokens(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]NodeToken, 0, len(rows))
	for _, r := range rows {
		out = append(out, nodeTokenDoc(r))
	}
	return out, nil
}

// RevokeNodeToken token'ı iptal eder.
func (s *Store) RevokeNodeToken(ctx context.Context, a Actor, id int32) error {
	return s.write(ctx, a, false, func(m *mut) error {
		before, err := m.q.GetNodeToken(ctx, id)
		if err != nil {
			return err
		}
		if before.RevokedAt != nil {
			return &ConflictError{"token zaten iptal edilmiş"}
		}
		after, err := m.q.RevokeNodeToken(ctx, id)
		if err != nil {
			return err
		}
		return m.audit("revoke", "node_token", key(id), nodeTokenDoc(before), nodeTokenDoc(after))
	})
}

// NodeIdentity doğrulanmış bir düğümün kimliğidir.
type NodeIdentity struct {
	TokenID int32
	Name    string
}

// AuthenticateNode token'ı doğrular. Özet karşılaştırması sabit zamanlıdır.
func (s *Store) AuthenticateNode(ctx context.Context, token string) (NodeIdentity, error) {
	rest, ok := strings.CutPrefix(token, nodeTokenPrefix)
	if !ok {
		return NodeIdentity{}, ErrUnauthenticated
	}
	idStr, _, ok := strings.Cut(rest, "_")
	id, err := strconv.ParseInt(idStr, 10, 32)
	if !ok || err != nil {
		return NodeIdentity{}, ErrUnauthenticated
	}
	t, err := s.q.GetNodeToken(ctx, int32(id))
	if err != nil {
		if mapPgErr(err) == ErrNotFound {
			return NodeIdentity{}, ErrUnauthenticated
		}
		return NodeIdentity{}, err
	}
	if subtle.ConstantTimeCompare(t.TokenHash, hashToken(token)) != 1 || t.RevokedAt != nil {
		return NodeIdentity{}, ErrUnauthenticated
	}
	return NodeIdentity{TokenID: t.ID, Name: t.Name}, nil
}

// TokenActive token'ın hâlâ geçerli (iptal edilmemiş) olduğunu döner.
func (s *Store) TokenActive(ctx context.Context, id int32) (bool, error) {
	t, err := s.q.GetNodeToken(ctx, id)
	if err != nil {
		if mapPgErr(err) == ErrNotFound {
			return false, nil
		}
		return false, err
	}
	return t.RevokedAt == nil, nil
}

// TouchNode düğümün son görülme bilgisini kaydeder.
func (s *Store) TouchNode(ctx context.Context, id int32, version uint64, addr string) error {
	return s.q.TouchNodeToken(ctx, dbq.TouchNodeTokenParams{ID: id, LastVersion: int64(version), LastAddr: addr})
}
