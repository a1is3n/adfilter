package config

import (
	"context"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/engine"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
)

const examplePath = "../../configs/adfilter.example.yaml"

func TestExampleConfig(t *testing.T) {
	snap, err := Load(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Policies) != 4 || len(snap.Sessions) != 2 {
		t.Fatalf("policies=%d sessions=%d", len(snap.Policies), len(snap.Sessions))
	}
	// Perşembe 10:00 İstanbul
	now := time.Date(2026, 10, 15, 10, 0, 0, 0, snap.Rules.Location())
	ip := netip.MustParseAddr

	cases := []struct {
		ip, q    string
		blocked  bool
		exempt   bool
		policy   uint32
		category string
	}{
		{"10.1.0.15", "www.facebook.com", true, false, 2, "social"}, // veli: Personel grubu (mesai)
		{"10.1.0.15", "business.facebook.com", false, false, 2, ""}, // beyaz liste
		{"10.1.0.15", "kotu.example", true, false, 2, filter.CategoryCustomBlacklist},
		{"10.1.0.16", "www.facebook.com", false, false, 4, ""},   // ayse: BT önceliği yüksek
		{"10.1.0.16", "x.xxx.example", false, false, 4, ""},      // BT serbest
		{"10.99.1.1", "a.wild.example", true, false, 3, "adult"}, // misafir kilitli
		{"10.5.5.5", "bet.example", true, false, 1, "gambling"},  // varsayılan
		{"10.5.5.5", "www.facebook.com", false, false, 1, ""},
		{"10.5.5.5", "dns.google", true, false, 1, filter.CategoryDoHBypass},
		{"10.5.5.5", "dc1.example.internal", false, true, 0, ""}, // muaf
		{"10.5.5.5", "filtre.example.internal", false, true, 0, ""},
		{"10.5.5.5", "engel.example.internal", false, true, 0, ""},
		{"10.5.5.5", "15.0.1.10.in-addr.arpa", false, true, 0, ""},
		{"10.5.5.5", filter.CanaryDomain, true, false, 1, filter.CategoryCanary},
	}
	for _, c := range cases {
		r := snap.Decide(ip(c.ip), c.q, now)
		if r.Blocked() != c.blocked || r.Exempt != c.exempt || r.Verdict.Category != c.category ||
			(!c.exempt && r.Decision.PolicyID != c.policy) {
			t.Errorf("%s %s: got blocked=%v exempt=%v policy=%d cat=%q (%s)",
				c.ip, c.q, r.Blocked(), r.Exempt, r.Decision.PolicyID, r.Verdict.Category, r.Decision.Reason)
		}
	}

	// Mesai dışında Personel grup kuralı etkin değil -> varsayılan politika
	evening := time.Date(2026, 10, 15, 20, 0, 0, 0, snap.Rules.Location())
	if r := snap.Decide(ip("10.1.0.15"), "www.facebook.com", evening); r.Decision.PolicyID != 1 || r.Blocked() {
		t.Errorf("mesai dışı: %+v", r.Decision)
	}
	if !snap.BlockPageIPv4.IsValid() || snap.BlockTTL != 60 || snap.LogExempt {
		t.Errorf("block page/ttl/log ayarları: %+v", snap)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const minimal = `
default_policy: 1
policies:
  - id: 1
    name: d
`

func build(t *testing.T, y string) error {
	t.Helper()
	f, err := Parse([]byte(y))
	if err != nil {
		return err
	}
	_, err = f.Build(t.TempDir())
	return err
}

func TestValidation(t *testing.T) {
	cases := map[string]string{
		"bilinmeyen alan":         minimal + "unknown_field: 1\n",
		"varsayılan yok":          "policies: [{id: 1}]\n",
		"varsayılan tanımsız":     "default_policy: 9\npolicies: [{id: 1}]\n",
		"politika id 0":           minimal + "  - id: 0\n",
		"politika tekrar":         minimal + "  - id: 1\n",
		"bilinmeyen kategori":     minimal + "  - id: 2\n    blocked_categories: [yok]\n",
		"geçersiz cevap tipi":     minimal + "  - id: 2\n    block_response: redirect\n",
		"block page adresi yok":   minimal + "  - id: 2\n    block_response: block_page\n",
		"kural politika tanımsız": minimal + "rules: [{id: 1, type: user, selector: ahmet, policy: 9}]\n",
		"kural id tekrar":         minimal + "rules: [{id: 1, type: user, selector: a, policy: 1}, {id: 1, type: user, selector: b, policy: 1}]\n",
		"kural id 0":              minimal + "rules: [{type: user, selector: a, policy: 1}]\n",
		"locked kullanıcı":        minimal + "rules: [{id: 1, type: user, selector: a, policy: 1, locked: true}]\n",
		"geçersiz subnet":         minimal + "rules: [{id: 1, type: subnet, selector: 10.0.0.0/33, policy: 1}]\n",
		"geçersiz gün":            minimal + "rules: [{id: 1, type: user, selector: a, policy: 1, schedule: {days: [xyz]}}]\n",
		"geçersiz saat":           minimal + "rules: [{id: 1, type: user, selector: a, policy: 1, schedule: {start: '9:00'}}]\n",
		"saat 24:30":              minimal + "rules: [{id: 1, type: user, selector: a, policy: 1, schedule: {end: '24:30'}}]\n",
		"oturum IP":               minimal + "sessions: [{ip: x, username: a}]\n",
		"oturum tekrar":           minimal + "sessions: [{ip: 10.0.0.1, username: a}, {ip: '::ffff:10.0.0.1', username: b}]\n",
		"oturum kullanıcı boş":    minimal + "sessions: [{ip: 10.0.0.1}]\n",
		"oturum grup SID":         minimal + "sessions: [{ip: 10.0.0.1, username: a, groups: [{name: g, sid: bad}]}]\n",
		"muaf domain":             minimal + "exempt: {domains: ['a..b']}\n",
		"block page ipv4":         minimal + "block_page: {ipv4: 'fd00::1'}\n",
		"block page ipv6":         minimal + "block_page: {ipv6: '10.0.0.1'}\n",
		"timezone":                minimal + "timezone: Mars/Olympus\n",
		"kategori dosyası yok":    minimal + "categories: [{name: c, files: [yok.txt]}]\n",
		"kategori tekrar":         minimal + "categories: [{name: c}, {name: C}]\n",
		"kategori domain":         minimal + "categories: [{name: c, domains: ['http://x']}]\n",
	}
	for name, y := range cases {
		if err := build(t, y); err == nil {
			t.Errorf("%s: hata bekleniyordu", name)
		}
	}
	if err := build(t, minimal); err != nil {
		t.Fatalf("minimal yapılandırma geçerli olmalı: %v", err)
	}
}

func TestDefaultsAndExempt(t *testing.T) {
	f, _ := Parse([]byte(minimal + "filter_fqdn: filtre.example.internal\n"))
	snap, err := f.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Rules.Location().String() != policy.DefaultTimezone || snap.BlockTTL != state.DefaultBlockTTL {
		t.Fatal("varsayılanlar uygulanmadı")
	}
	for _, q := range []string{"1.0.0.10.in-addr.arpa", "x.ip6.arpa", "filtre.example.internal"} {
		if _, ok := snap.Exempt.Match(q); !ok {
			t.Errorf("%s muaf olmalı", q)
		}
	}
	if _, ok := snap.Exempt.Match("dc.example.internal"); ok {
		t.Error("iç domain varsayılan listede değil, açıkça eklenmeli")
	}

	// Boş liste verilse de ters DNS bölgeleri ve filtre FQDN'i muaftır.
	f, _ = Parse([]byte(minimal + "filter_fqdn: filtre.example.internal\nexempt: {domains: []}\nblock_ttl: 0\n"))
	snap, err = f.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Exempt.Match("x.in-addr.arpa"); !ok {
		t.Error("ters DNS bölgeleri her zaman muaf olmalı")
	}
	if _, ok := snap.Exempt.Match("filtre.example.internal"); !ok {
		t.Error("filtre FQDN her zaman muaf olmalı")
	}
	if snap.BlockTTL != 0 {
		t.Error("block_ttl: 0 açıkça verilebilmeli")
	}
}

func TestMappedSessionIP(t *testing.T) {
	f, _ := Parse([]byte(minimal + "sessions: [{ip: '::ffff:10.0.0.7', username: ahmet}]\n"))
	snap, err := f.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Session(netip.MustParseAddr("10.0.0.7")) == nil || snap.Session(netip.MustParseAddr("::ffff:10.0.0.7")) == nil {
		t.Fatal("mapped oturum IP'si unmap edilmeli")
	}
}

func TestWatcherReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	list := filepath.Join(dir, "l.txt")
	writeFile(t, list, "bad.example\n")
	base := minimal + "categories: [{name: c, files: [l.txt]}]\n"
	writeFile(t, path, base)

	store := &engine.Store{}
	var mu sync.Mutex
	var logs []string
	w := &Watcher{Path: path, Interval: 20 * time.Millisecond, Store: store,
		Logf: func(f string, a ...any) { mu.Lock(); logs = append(logs, f); mu.Unlock() }}
	if err := w.Init(); err != nil {
		t.Fatal(err)
	}
	v1 := store.Load()
	if v1.Version != 1 {
		t.Fatalf("version %d", v1.Version)
	}

	// Değişiklik yok -> yeniden yükleme yok
	if changed, err := w.Check(); changed || err != nil {
		t.Fatalf("changed=%v err=%v", changed, err)
	}

	// Geçersiz içerik -> eski snapshot korunur, hata döner
	writeFile(t, path, base+"rules: [{id: 1, type: user, selector: a, policy: 99}]\n")
	if _, err := w.Check(); err == nil || !strings.Contains(err.Error(), "99") {
		t.Fatalf("hata bekleniyordu: %v", err)
	}
	if store.Load() != v1 {
		t.Fatal("geçersiz dosyada eski snapshot korunmalı")
	}
	// Aynı bozuk içerik tekrar denenmez (log seli olmasın)
	if changed, _ := w.Check(); changed {
		t.Fatal("aynı içerik tekrar yüklenmemeli")
	}

	// Liste dosyası değişince yeniden yüklenir (yapılandırma metni aynı)
	writeFile(t, path, base)
	if _, err := w.Check(); err != nil {
		t.Fatal(err)
	}
	v2 := store.Load()
	writeFile(t, list, "bad.example\nworse.example\n")
	future := time.Now().Add(time.Hour)
	os.Chtimes(list, future, future)
	if changed, err := w.Check(); !changed || err != nil {
		t.Fatalf("liste değişikliği algılanmalı: changed=%v err=%v", changed, err)
	}
	v3 := store.Load()
	if v3 == v2 || v3.Version <= v2.Version || v3.Categories.Len() != v2.Categories.Len()+1 {
		t.Fatalf("yeni snapshot bekleniyordu: v2=%d v3=%d", v2.Version, v3.Version)
	}

	// Run döngüsü arka planda değişikliği alır
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	writeFile(t, path, base+"block_ttl: 5\n")
	deadline := time.Now().Add(3 * time.Second)
	for store.Load().BlockTTL != 5 {
		if time.Now().After(deadline) {
			t.Fatal("Run değişikliği yüklemedi")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestInitFailsOnInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, path, "default_policy: 5\n")
	w := &Watcher{Path: path, Store: &engine.Store{}}
	if err := w.Init(); err == nil {
		t.Fatal("geçersiz ilk yapılandırma başlatmayı durdurmalı")
	}
	if w.Store.Load() != nil {
		t.Fatal("snapshot yüklenmemeli")
	}
}

type memCached map[string]string

func (m memCached) OpenCached(name string) (io.ReadCloser, error) {
	s, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(s)), nil
}

func TestLoadWithCache(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "e.yaml")
	os.WriteFile(p, []byte(`
default_policy: 1
categories:
  - {name: malware, cached: true}
  - {name: TIF, cached: true, domains: [elle.example]}
policies:
  - {id: 1, name: Acil, blocked_categories: [malware, tif]}
`), 0o644)
	snap, cr, err := LoadWithCache(p, memCached{"malware": "kotu.example\n"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cr.Loaded, []string{"malware"}) || !slices.Equal(cr.Missing, []string{"tif"}) {
		t.Fatalf("sonuç %+v", cr)
	}
	for _, d := range []string{"a.kotu.example", "elle.example"} {
		if cats := snap.Categories.Lookup(d); len(cats) == 0 {
			t.Errorf("%s eşleşmeli", d)
		}
	}
	// Liste kaynağı olmadan da geçerlidir (açılıştaki doğrulama).
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
}
