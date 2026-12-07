// Package testch, test/clickhouse konteynerine karşı çalışan entegrasyon
// testleri içindir. ADFILTER_TEST_CH_DIR (konteynerin /out dizini: CA ve
// test parolaları) tanımlı değilse test atlanır; make test bu değişkeni ve
// ADFILTER_TEST_CH_URL'i ayarlar.
//
// Tüm paketler aynı adfilter veritabanını kullanır. Testler birbirinin
// verisini görmemek için benzersiz düğüm adları kullanır; tablo ayarlarını
// (TTL) değiştiren testler ve ClickHouse yapılandırılmış bir API başlatan
// testler (bakım döngüsü TTL'leri ayarlara göre değiştirir) Lock ile sıraya girer.
package testch

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/a1is3n/adfilter/internal/clickhouse"
)

// EnvDir test ClickHouse çıktılarının bulunduğu dizini tutan değişkendir.
const EnvDir = "ADFILTER_TEST_CH_DIR"

// CH test ClickHouse'unun bilgileridir.
type CH struct {
	URL          string
	CAFile       string
	APIPassword  string // adfilter_api
	NodePassword string // adfilter_node
}

// Get test ClickHouse'unun bilgilerini döner veya testi atlar.
func Get(t testing.TB) *CH {
	t.Helper()
	dir := os.Getenv(EnvDir)
	if dir == "" {
		t.Skipf("%s tanımlı değil; ClickHouse testleri atlandı (make test kullanın)", EnvDir)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("test ClickHouse'u hazır değil: %v", err)
		}
		return strings.TrimSpace(string(b))
	}
	url := os.Getenv("ADFILTER_TEST_CH_URL")
	if url == "" {
		url = "https://clickhouse:9443"
	}
	return &CH{URL: url, CAFile: filepath.Join(dir, "ca.pem"), APIPassword: read("api_password"),
		NodePassword: read("node_password")}
}

// API adfilter_api kullanıcısıyla istemci döner.
func (c *CH) API(t testing.TB) *clickhouse.Client {
	t.Helper()
	return c.client(t, "adfilter_api", c.APIPassword)
}

// Node adfilter_node kullanıcısıyla (yalnızca INSERT) istemci döner.
func (c *CH) Node(t testing.TB) *clickhouse.Client {
	t.Helper()
	return c.client(t, "adfilter_node", c.NodePassword)
}

func (c *CH) client(t testing.TB, user, pw string) *clickhouse.Client {
	cl, err := clickhouse.New(clickhouse.Config{URL: c.URL, User: user, Password: pw, CAFile: c.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// UniqueNode testin kayıtlarını ayırt eden benzersiz bir düğüm adı döner.
func UniqueNode(prefix string) string {
	b := make([]byte, 6)
	rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// Lock, tablo ayarlarını değiştiren testleri paketler arasında sıraya sokar
// (go test paketleri aynı makinede paralel çalıştırır). Test bitince bırakılır.
func Lock(t testing.TB) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "adfilter-testch.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	})
}
