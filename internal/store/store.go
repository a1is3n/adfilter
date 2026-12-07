// Package store, kontrol düzleminin PostgreSQL üzerindeki işlemlerini içerir.
// Her yazma işlemi tek bir transaction'da: varlığı değiştirir, tüm durumun hâlâ
// derlenebilir olduğunu doğrular, audit kaydı yazar ve bump_state() ile durum
// sürümünü artırır (DNS düğümleri bu sürümden delta alır).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/a1is3n/adfilter/internal/db/dbq"
	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/secretbox"
	"github.com/a1is3n/adfilter/internal/state"
)

// Hata türleri; REST katmanı bunları HTTP durum kodlarına eşler.
var (
	ErrNotFound         = errors.New("kayıt bulunamadı")
	ErrVersionConflict  = errors.New("kayıt başka biri tarafından değiştirildi; yeniden yükleyip tekrar deneyin")
	ErrPreconditionNeed = errors.New("If-Match başlığı gerekli")
)

// ValidationError geçersiz girdiyi açıklar (HTTP 400).
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &ValidationError{fmt.Sprintf(format, a...)} }

// ConflictError, kayıt başka kayıtlarca kullanıldığı veya benzersizlik ihlali
// olduğu için işlemin yapılamadığını açıklar (HTTP 409).
type ConflictError struct{ Msg string }

func (e *ConflictError) Error() string { return e.Msg }

// Actor değişikliği yapan kimliktir (audit log için).
type Actor struct {
	Name       string
	RemoteAddr string
}

// AuditEvent, audit log'a yazılmış bir kaydın özetidir (Graylog'a iletilir).
type AuditEvent struct {
	Actor      string
	RemoteAddr string
	Action     string
	Entity     string
	Key        string
}

// Store PostgreSQL işlemleridir.
type Store struct {
	pool *pgxpool.Pool
	q    *dbq.Queries
	// OnAudit, audit kaydı kalıcı olarak yazıldıktan sonra (transaction
	// commit edildikten sonra) çağrılır; nil olabilir. Bloklamamalıdır.
	OnAudit func(AuditEvent)
	// Secrets veritabanında saklanan sırları (SMTP parolası) şifreler; nil
	// ise parola saklanamaz (kimlik doğrulamasız relay yine kullanılabilir).
	Secrets *secretbox.Box
	// SystemForwardDomains düğümün Corefile'ında API'den bağımsız yönlendirilen
	// domainlerdir (AD domaini, 10.in-addr.arpa); koşullu yönlendirme olarak
	// eklenemezler (sorgu düğümde o bloğa gider, panel kaydı etkisiz kalırdı).
	SystemForwardDomains []string
	// Now saattir (testler için); nil => time.Now.
	Now func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) emitAudit(evs ...AuditEvent) {
	if s.OnAudit == nil {
		return
	}
	for _, e := range evs {
		s.OnAudit(e)
	}
}

// New store döner.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: dbq.New(pool)}
}

// Pool bağlantı havuzunu döner.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Version güncel durum sürümünü döner.
func (s *Store) Version(ctx context.Context) (uint64, error) {
	v, err := s.q.GetStateVersion(ctx)
	return uint64(v), err
}

// mut, bir yazma transaction'ının yardımcılarıdır.
type mut struct {
	ctx      context.Context
	q        *dbq.Queries
	actor    Actor
	validate bool
	now      time.Time
	audits   []AuditEvent // commit'ten sonra OnAudit'e verilir
}

// bump durum sürümünü artırır ve değişikliği günlüğe ekler.
func (m *mut) bump(entity, key string) error {
	_, err := m.q.BumpState(m.ctx, dbq.BumpStateParams{Entity: entity, EntityKey: key})
	return err
}

// audit bir audit kaydı yazar. before/after nil olabilir.
func (m *mut) audit(action, entity, key string, before, after any) error {
	enc := func(v any) (json.RawMessage, error) {
		if v == nil {
			return nil, nil
		}
		return json.Marshal(v)
	}
	b, err := enc(before)
	if err != nil {
		return err
	}
	a, err := enc(after)
	if err != nil {
		return err
	}
	if err := m.q.InsertAudit(m.ctx, dbq.InsertAuditParams{
		Actor: m.actor.Name, Action: action, Entity: entity, EntityKey: key,
		Before: b, After: a, RemoteAddr: m.actor.RemoteAddr,
	}); err != nil {
		return err
	}
	m.audits = append(m.audits, AuditEvent{Actor: m.actor.Name, RemoteAddr: m.actor.RemoteAddr, Action: action, Entity: entity, Key: key})
	return nil
}

// write fn'i bir transaction içinde çalıştırır; validate true ise commit'ten
// önce tüm durumun derlenebildiği doğrulanır.
func (s *Store) write(ctx context.Context, actor Actor, validate bool, fn func(m *mut) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	m := &mut{ctx: ctx, q: s.q.WithTx(tx), actor: actor, validate: validate, now: s.now()}
	if err := fn(m); err != nil {
		return mapPgErr(err)
	}
	if validate {
		if err := validateState(ctx, m.q, m.now); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return mapPgErr(err)
	}
	s.emitAudit(m.audits...)
	return nil
}

// validateState transaction içindeki durumu (oturumlar hariç) derleyerek
// çapraz kuralları (ör. block_page için adres, varsayılan politika) denetler.
// Kategori listeleri yüklenmez; yalnızca adlar kullanılır.
func validateState(ctx context.Context, q *dbq.Queries, now time.Time) error {
	m, err := loadModel(ctx, q, false, now)
	if err != nil {
		return err
	}
	b := state.NewIndexBuilder()
	for _, c := range m.Categories {
		if _, err := b.Category(c.Name); err != nil {
			return invalid("%v", err)
		}
	}
	in := state.Input{Settings: m.Settings, Index: b.Build()}
	for _, p := range m.Policies {
		in.Policies = append(in.Policies, p)
	}
	for _, r := range m.Rules {
		in.Rules = append(in.Rules, r)
	}
	if _, err := state.Build(in); err != nil {
		return invalid("%v", err)
	}
	return nil
}

func mapPgErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return &ConflictError{"aynı değere sahip bir kayıt zaten var (" + pe.ConstraintName + ")"}
		case "23503":
			return &ConflictError{"kayıt başka kayıtlar tarafından kullanılıyor veya başvurulan kayıt yok (" + pe.ConstraintName + ")"}
		case "23514", "22P02", "23502":
			return invalid("geçersiz değer: %s", pe.Message)
		}
	}
	return err
}

// normalizeDomains liste girdilerini normalleştirir, tekrarları atar.
func normalizeDomains(field string, in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	var bad []string
	for _, d := range in {
		n, ok := domain.ParseListEntry(d)
		if !ok {
			bad = append(bad, d)
			continue
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(bad) > 0 {
		return nil, invalid("%s: geçersiz domain: %s", field, strings.Join(bad, ", "))
	}
	return out, nil
}
