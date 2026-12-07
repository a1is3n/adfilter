package store

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/filter"
)

// EntitySource blocklist kaynaklarının audit varlık adıdır.
const EntitySource = "list_source"

// Kaynak türleri.
const (
	SourceUT1    = "ut1"    // Université Toulouse 1 Capitole blacklists (kategori.tar.gz)
	SourceHagezi = "hagezi" // Hagezi dns-blocklists (düz domain listesi)
	SourceURL    = "url"    // herhangi bir düz/hosts/adblock listesi
)

// UT1URL UT1 kategorisinin indirme adresidir.
func UT1URL(category string) string {
	return "https://dsi.ut-capitole.fr/blacklists/download/" + category + ".tar.gz"
}

// MinSourceInterval güncelleme aralığının alt sınırıdır.
const MinSourceInterval = 15 * time.Minute

// Source bir blocklist kaynağının REST gösterimidir.
type Source struct {
	ID              uint32     `json:"id"`
	CategoryID      uint32     `json:"category_id"`
	Category        string     `json:"category"`
	Kind            string     `json:"kind"`
	URL             string     `json:"url"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	Status          string     `json:"status"` // new, ok, error, pending
	LastAttemptAt   *time.Time `json:"last_attempt_at"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastError       string     `json:"last_error"`
	DomainCount     int        `json:"domain_count"`
	SHA256          string     `json:"sha256"`
	PendingSHA      string     `json:"pending_sha"`
	PendingCount    int        `json:"pending_count"`
	PendingReason   string     `json:"pending_reason"`
	FailCount       int        `json:"fail_count"` // art arda başarısız deneme
	Version         int32      `json:"version"`

	// Güncelleyici için (JSON'da yok).
	ETag         string `json:"-"`
	LastModified string `json:"-"`
}

func sourceDoc(r dbq.ListSourcesRow) Source {
	return Source{ID: uint32(r.ID), CategoryID: uint32(r.CategoryID), Category: r.CategoryName, Kind: r.Kind, URL: r.Url,
		IntervalSeconds: int(r.IntervalSeconds), Enabled: r.Enabled, Status: r.Status, LastAttemptAt: r.LastAttemptAt,
		LastSuccessAt: r.LastSuccessAt, LastError: r.LastError, DomainCount: int(r.CategoryCount), SHA256: r.CategorySha256,
		PendingSHA: r.PendingSha, PendingCount: int(r.PendingCount), PendingReason: r.PendingReason, FailCount: int(r.FailCount),
		Version: r.Version, ETag: r.Etag, LastModified: r.LastModified}
}

// Interval güncelleme aralığıdır.
func (s *Source) Interval() time.Duration { return time.Duration(s.IntervalSeconds) * time.Second }

// ListSources tüm kaynakları kategori adına göre sıralı döner.
func (s *Store) ListSources(ctx context.Context) ([]Source, error) {
	rows, err := s.q.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Source, 0, len(rows))
	for _, r := range rows {
		out = append(out, sourceDoc(r))
	}
	return out, nil
}

// GetSource kaynağı döner.
func (s *Store) GetSource(ctx context.Context, id uint32) (*Source, error) {
	r, err := s.q.GetSource(ctx, int32(id))
	if err != nil {
		return nil, mapPgErr(err)
	}
	d := sourceDoc(dbq.ListSourcesRow(r))
	return &d, nil
}

// SourceInput kaynak oluşturma/güncelleme girdisidir.
type SourceInput struct {
	Kind            string `json:"kind"`     // ut1, hagezi, url (oluştururken)
	Category        string `json:"category"` // kategori adı (oluştururken); UT1'de UT1 kategori adı
	URL             string `json:"url"`      // ut1'de boş => standart adres
	IntervalSeconds int    `json:"interval_seconds"`
	Enabled         *bool  `json:"enabled"`
	Description     string `json:"description"`
}

var categoryName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (in *SourceInput) validate(create bool) error {
	in.URL = strings.TrimSpace(in.URL)
	if create {
		in.Category = strings.ToLower(strings.TrimSpace(in.Category))
		if !categoryName.MatchString(in.Category) {
			return invalid("kategori adı küçük harf, rakam, - ve _ içermeli: %q", in.Category)
		}
		switch in.Kind {
		case SourceUT1:
			if in.URL == "" {
				in.URL = UT1URL(in.Category)
			}
		case SourceHagezi, SourceURL:
		default:
			return invalid("kaynak türü ut1, hagezi veya url olmalı")
		}
	}
	if !strings.HasPrefix(in.URL, "https://") && !strings.HasPrefix(in.URL, "http://") {
		return invalid("adres http:// veya https:// ile başlamalı")
	}
	// Adres view yetkisine, audit'e ve loglara düz yazılır; içinde parola olamaz.
	if u, err := url.Parse(in.URL); err != nil || u.Host == "" {
		return invalid("adres geçersiz")
	} else if u.User != nil {
		return invalid("adres kullanıcı adı veya parola içeremez (https://kullanıcı:parola@... desteklenmez)")
	}
	if in.IntervalSeconds == 0 {
		in.IntervalSeconds = 86400
	}
	if time.Duration(in.IntervalSeconds)*time.Second < MinSourceInterval {
		return invalid("güncelleme aralığı en az %s olmalı", MinSourceInterval)
	}
	return nil
}

// CreateSource kaynak ekler; kategori yoksa oluşturur. Kategorinin başka bir
// kaynağı varsa çakışma döner.
func (s *Store) CreateSource(ctx context.Context, a Actor, in SourceInput) (*Source, error) {
	if err := in.validate(true); err != nil {
		return nil, err
	}
	var id int32
	err := s.write(ctx, a, false, func(m *mut) error {
		c, err := m.q.GetCategoryByName(ctx, in.Category)
		if mapPgErr(err) == ErrNotFound {
			desc := in.Description
			if desc == "" && in.Kind == SourceUT1 {
				desc = "UT1: " + in.Category
			}
			if c, err = m.q.CreateCategory(ctx, dbq.CreateCategoryParams{Name: in.Category, Description: desc}); err != nil {
				return err
			}
			if err := m.audit("create", EntityCategory, key(c.ID), nil, categoryDoc(c)); err != nil {
				return err
			}
			if err := m.bump(EntityCategory, key(c.ID)); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if c.Builtin {
			return &ConflictError{"yerleşik kategoriye kaynak eklenemez"}
		}
		src, err := m.q.CreateSource(ctx, dbq.CreateSourceParams{CategoryID: c.ID, Kind: in.Kind, Url: in.URL,
			IntervalSeconds: int32(in.IntervalSeconds)})
		if err != nil {
			return err
		}
		id = src.ID
		return m.audit("create", EntitySource, key(src.ID), nil, map[string]any{"category": c.Name, "kind": in.Kind,
			"url": in.URL, "interval_seconds": in.IntervalSeconds})
	})
	if err != nil {
		return nil, err
	}
	return s.GetSource(ctx, uint32(id))
}

// UpdateSource adresi, aralığı ve etkinliği değiştirir.
func (s *Store) UpdateSource(ctx context.Context, a Actor, id uint32, in SourceInput, expectedVersion int32) (*Source, error) {
	cur, err := s.GetSource(ctx, id)
	if err != nil {
		return nil, err
	}
	if in.URL == "" {
		in.URL = cur.URL
	}
	if in.IntervalSeconds == 0 {
		in.IntervalSeconds = cur.IntervalSeconds
	}
	if err := in.validate(false); err != nil {
		return nil, err
	}
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	err = s.write(ctx, a, false, func(m *mut) error {
		if _, err := m.q.UpdateSourceSettings(ctx, dbq.UpdateSourceSettingsParams{ID: int32(id), Url: in.URL,
			IntervalSeconds: int32(in.IntervalSeconds), Enabled: enabled, ExpectedVersion: expectedVersion}); err != nil {
			return versionErr(err)
		}
		type cfg struct {
			URL      string `json:"url"`
			Interval int    `json:"interval_seconds"`
			Enabled  bool   `json:"enabled"`
		}
		return m.audit("update", EntitySource, key(int32(id)), cfg{cur.URL, cur.IntervalSeconds, cur.Enabled},
			cfg{in.URL, in.IntervalSeconds, enabled})
	})
	if err != nil {
		return nil, err
	}
	return s.GetSource(ctx, id)
}

// DeleteSource kaynağı siler; kategori ve son listesi kalır.
func (s *Store) DeleteSource(ctx context.Context, a Actor, id uint32) error {
	cur, err := s.GetSource(ctx, id)
	if err != nil {
		return err
	}
	return s.write(ctx, a, false, func(m *mut) error {
		if _, err := m.q.DeleteSource(ctx, int32(id)); err != nil {
			return err
		}
		return m.audit("delete", EntitySource, key(int32(id)), map[string]any{"category": cur.Category, "url": cur.URL}, nil)
	})
}

// RequestSourceRefresh kaynağı bir sonraki turda güncellenecek şekilde işaretler.
func (s *Store) RequestSourceRefresh(ctx context.Context, id uint32) error {
	return s.q.RequestSourceRefresh(ctx, int32(id))
}

// SourceAttempt bir güncelleme denemesinin sonucudur.
type SourceAttempt struct {
	At           time.Time
	Status       string // ok, error, pending
	Success      bool   // önbellek doğrulayıcıları ve last_success_at güncellensin
	Error        string
	ETag         string
	LastModified string
	PendingSHA   string
	PendingCount int
	PendingWhy   string
}

// RecordSourceAttempt güncelleyicinin sonucunu yazar (audit'e yazılmaz;
// liste değişikliği SetCategoryList ile ayrıca kaydedilir).
func (s *Store) RecordSourceAttempt(ctx context.Context, id uint32, at SourceAttempt) error {
	return s.q.RecordSourceAttempt(ctx, dbq.RecordSourceAttemptParams{ID: int32(id), At: &at.At, Status: at.Status,
		LastError: at.Error, Success: at.Success, Etag: at.ETag, LastModified: at.LastModified, PendingSha: at.PendingSHA,
		PendingCount: int32(at.PendingCount), PendingReason: at.PendingWhy})
}

// PendingHashes onay bekleyen listelerin özetleridir (blob temizliğinde korunur).
func (s *Store) PendingHashes(ctx context.Context) ([]string, error) {
	return s.q.PendingHashes(ctx)
}

// SetCategoryBlockResponse kategori bazında engelleme cevabını değiştirir
// ("" => politikadaki tip). DNS düğümlerine gider.
func (s *Store) SetCategoryBlockResponse(ctx context.Context, a Actor, id uint32, resp string) (*Category, error) {
	if resp != "" && !filter.BlockResponse(resp).Valid() {
		return nil, invalid("engelleme cevabı nxdomain, zero_ip, block_page veya boş (politikadaki) olmalı")
	}
	var out *Category
	err := s.write(ctx, a, true, func(m *mut) error {
		before, err := m.q.GetCategory(ctx, int32(id))
		if err != nil {
			return err
		}
		c, err := m.q.UpdateCategoryBlockResponse(ctx, dbq.UpdateCategoryBlockResponseParams{ID: int32(id), BlockResponse: resp})
		if err != nil {
			return err
		}
		d := categoryDoc(c)
		out = &d
		if err := m.audit("update", EntityCategory, key(c.ID), map[string]string{"block_response": before.BlockResponse},
			map[string]string{"block_response": resp}); err != nil {
			return err
		}
		return m.bump(EntityCategory, key(c.ID))
	})
	return out, err
}
