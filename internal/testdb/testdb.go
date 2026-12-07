// Package testdb, testler için her çağrıda boş ve migration'ları uygulanmış
// ayrı bir PostgreSQL veritabanı oluşturur. ADFILTER_TEST_DATABASE_URL
// tanımlı değilse test atlanır (make test bu değişkeni ayarlar).
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/a1is3n/adfilter/internal/db"
)

// EnvURL test veritabanı sunucusunun bağlantı adresini tutan değişkendir.
const EnvURL = "ADFILTER_TEST_DATABASE_URL"

// NewURL boş bir test veritabanı oluşturur (migration uygulanmaz), test
// bitince siler ve bağlantı adresini döner.
func NewURL(t testing.TB) string {
	t.Helper()
	base := os.Getenv(EnvURL)
	if base == "" {
		t.Skipf("%s tanımlı değil; PostgreSQL testleri atlandı (make test kullanın)", EnvURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("test veritabanı sunucusuna bağlanılamadı: %v", err)
	}
	defer admin.Close(ctx)
	b := make([]byte, 6)
	rand.Read(b)
	name := "adfilter_test_" + hex.EncodeToString(b)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if c, err := pgx.Connect(ctx, base); err == nil {
			c.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			c.Close(ctx)
		}
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// New yeni bir test veritabanı oluşturur, migration'ları uygular ve test
// bitince siler.
func New(t testing.TB) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, NewURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("migration: %v", err)
	}
	return pool
}
