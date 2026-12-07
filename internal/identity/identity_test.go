package identity

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/a1is3n/adfilter/internal/addir"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

const (
	sidAli      = "S-1-5-21-1-2-3-1104"
	sidMuhasebe = "S-1-5-21-1-2-3-1106"
	sidUsers    = "S-1-5-21-1-2-3-513"
)

type fakeDir struct {
	mu       sync.Mutex
	down     bool
	sidDown  bool
	lookups  int
	resolves [][]string
	users    map[string]addir.User
	names    map[string]string
}

func (d *fakeDir) Lookup(_ context.Context, u string) (addir.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lookups++
	if d.down {
		return addir.User{}, &addir.UnavailableError{Err: errors.New("bağlantı reddedildi")}
	}
	x, ok := d.users[u]
	if !ok {
		return addir.User{}, addir.ErrNotFound
	}
	return x, nil
}

func (d *fakeDir) ResolveSIDs(_ context.Context, sids []string) (map[string]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down || d.sidDown {
		return nil, &addir.UnavailableError{Err: errors.New("bağlantı reddedildi")}
	}
	d.resolves = append(d.resolves, slices.Clone(sids))
	out := map[string]string{}
	for _, s := range sids {
		if n, ok := d.names[s]; ok {
			out[s] = n
		}
	}
	return out, nil
}

type fakePersist struct {
	mu sync.Mutex
	m  map[string]store.DirectoryUser
}

func (p *fakePersist) SaveDirectoryUser(_ context.Context, u store.DirectoryUser) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[u.Username] = u
	return nil
}

func (p *fakePersist) GetDirectoryUser(_ context.Context, u string) (store.DirectoryUser, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	x, ok := p.m[u]
	if !ok {
		return x, store.ErrNotFound
	}
	return x, nil
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type harness struct {
	r   *Resolver
	d   *fakeDir
	p   *fakePersist
	now time.Time
	log *logBuf
}

func newHarness() *harness {
	h := &harness{now: time.Date(2026, 10, 16, 8, 0, 0, 0, time.UTC), log: &logBuf{},
		d: &fakeDir{users: map[string]addir.User{
			"ahmet": {Username: "ahmet", SID: sidAli, GroupSIDs: []string{sidUsers, sidMuhasebe, "S-1-5-21-1-2-3-9999"}},
			"eski":  {Username: "eski", SID: "S-1-5-21-1-2-3-1200", Disabled: true},
		}, names: map[string]string{sidUsers: "Domain Users", sidMuhasebe: "Muhasebe"}},
		p: &fakePersist{m: map[string]store.DirectoryUser{}}}
	h.r = New(h.d, h.p, Config{}, slog.New(slog.NewTextHandler(h.log, nil)), prometheus.NewRegistry())
	h.r.now = func() time.Time { return h.now }
	return h
}

func TestLookupAndCache(t *testing.T) {
	h := newHarness()
	ctx := context.Background()
	id, err := h.r.Lookup(ctx, `EXAMPLE\Ahmet`)
	if err != nil {
		t.Fatal(err)
	}
	want := []policy.Group{{SID: sidUsers, Name: "Domain Users"}, {SID: sidMuhasebe, Name: "Muhasebe"},
		{SID: "S-1-5-21-1-2-3-9999"}} // dizinde adı bulunamayan SID adsız kalır
	if id.Username != "ahmet" || id.SID != sidAli || !slices.Equal(id.Groups, want) || id.Stale || !id.FetchedAt.Equal(h.now) {
		t.Fatalf("kimlik: %+v", id)
	}
	if p := h.p.m["ahmet"]; p.UserSID != sidAli || len(p.Groups) != 3 {
		t.Fatalf("son bilinen kimlik kaydedilmedi: %+v", p)
	}

	// Dönen dilim cache'i değiştiremez.
	id.Groups[0].Name = "x"
	// 10 dakika içinde dizine gidilmez.
	h.now = h.now.Add(9 * time.Minute)
	id2, _ := h.r.Lookup(ctx, "ahmet")
	if h.d.lookups != 1 || id2.Groups[0].Name != "Domain Users" {
		t.Fatalf("cache: lookups=%d %+v", h.d.lookups, id2)
	}
	// Süre dolunca yeniden sorgulanır; SID adları 1 saat cache'te kalır.
	h.now = h.now.Add(2 * time.Minute)
	h.d.names[sidMuhasebe] = "Muhasebe-Yeni"
	id3, _ := h.r.Lookup(ctx, "ahmet")
	if h.d.lookups != 2 || len(h.d.resolves) != 1 || id3.Groups[1].Name != "Muhasebe" {
		t.Fatalf("grup cache'i: lookups=%d resolves=%v %+v", h.d.lookups, h.d.resolves, id3)
	}
	h.now = h.now.Add(time.Hour)
	id4, _ := h.r.Lookup(ctx, "ahmet")
	if len(h.d.resolves) != 2 || id4.Groups[1].Name != "Muhasebe-Yeni" {
		t.Fatalf("SID cache'i süresi: resolves=%v %+v", h.d.resolves, id4)
	}
	if n := testutil.ToFloat64(h.r.mLookups.WithLabelValues("cache")); n != 1 {
		t.Errorf("cache metriği %v", n)
	}
	if testutil.ToFloat64(h.r.mUp) != 1 {
		t.Error("directory_up 1 olmalı")
	}
}

func TestLookupErrors(t *testing.T) {
	h := newHarness()
	ctx := context.Background()
	if _, err := h.r.Lookup(ctx, "yok"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("bilinmeyen kullanıcı: %v", err)
	}
	if _, err := h.r.Lookup(ctx, "eski"); !errors.Is(err, ErrDisabled) {
		t.Errorf("devre dışı: %v", err)
	}
	if _, err := h.r.Lookup(ctx, ""); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("boş: %v", err)
	}
	// Kullanıcı dizinden silinirse cache'teki kaydı da silinir.
	if _, err := h.r.Lookup(ctx, "ahmet"); err != nil {
		t.Fatal(err)
	}
	delete(h.d.users, "ahmet")
	h.now = h.now.Add(11 * time.Minute)
	if _, err := h.r.Lookup(ctx, "ahmet"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("silinen kullanıcı: %v", err)
	}
}

func TestStaleFallback(t *testing.T) {
	h := newHarness()
	ctx := context.Background()
	fresh, _ := h.r.Lookup(ctx, "ahmet")

	// LDAP düştü: bellekteki son bilinen gruplar kullanılır.
	h.d.down = true
	h.now = h.now.Add(3 * time.Hour)
	id, err := h.r.Lookup(ctx, "ahmet")
	if err != nil {
		t.Fatal(err)
	}
	if !id.Stale || id.GroupsUnknown || !slices.Equal(id.Groups, fresh.Groups) || !id.FetchedAt.Equal(fresh.FetchedAt) {
		t.Fatalf("eski kimlik: %+v", id)
	}
	if testutil.ToFloat64(h.r.mUp) != 0 || testutil.ToFloat64(h.r.mStale) != 1 {
		t.Errorf("metrikler: up=%v stale=%v", testutil.ToFloat64(h.r.mUp), testutil.ToFloat64(h.r.mStale))
	}
	// Eski sonuç cache'lenmez: her heartbeat dizini yeniden dener (addir
	// bağlantı denemelerini kendisi seyreltir).
	before := h.d.lookups
	h.r.Lookup(ctx, "ahmet")
	if h.d.lookups != before+1 {
		t.Error("dizin yeniden denenmedi")
	}
	logs := h.log.String()
	if !strings.Contains(logs, "LDAP dizinine ulaşılamıyor") || strings.Count(logs, "son bilinen gruplarla sürdürülüyor") != 1 {
		t.Errorf("loglar (geçiş ve kullanıcı başına bir uyarı bekleniyor):\n%s", logs)
	}

	// API yeniden başladı (bellek boş): PostgreSQL'deki son bilinen kayıt.
	r2 := New(h.d, h.p, Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	r2.now = h.r.now
	id, _ = r2.Lookup(ctx, "ahmet")
	if !id.Stale || id.GroupsUnknown || id.SID != sidAli || len(id.Groups) != 3 {
		t.Fatalf("kalıcı kayıttan: %+v", id)
	}

	// 24 saati geçti: gruplar bilinmiyor, oturum yalnızca kullanıcı adıyla.
	h.now = fresh.FetchedAt.Add(24*time.Hour + time.Second)
	id, _ = h.r.Lookup(ctx, "ahmet")
	if !id.Stale || !id.GroupsUnknown || id.Username != "ahmet" || id.SID != "" || len(id.Groups) != 0 {
		t.Fatalf("süresi geçmiş: %+v", id)
	}
	if !strings.Contains(h.log.String(), "grupsuz") {
		t.Error("grupsuz oturum logu yok")
	}
	if n := testutil.ToFloat64(h.r.mLookups.WithLabelValues("no_groups")); n != 1 {
		t.Errorf("no_groups metriği %v", n)
	}

	// Hiç görülmemiş kullanıcı da grupsuz döner (Kerberos kimliği doğrulandı).
	id, _ = h.r.Lookup(ctx, "veli")
	if !id.GroupsUnknown || id.Username != "veli" {
		t.Fatalf("yeni kullanıcı: %+v", id)
	}

	// LDAP geri geldi.
	h.d.down = false
	id, _ = h.r.Lookup(ctx, "ahmet")
	if id.Stale || len(id.Groups) != 3 {
		t.Fatalf("toparlanma: %+v", id)
	}
	if testutil.ToFloat64(h.r.mUp) != 1 || testutil.ToFloat64(h.r.mStale) != 1 { // veli hâlâ eski
		t.Errorf("metrikler: up=%v stale=%v", testutil.ToFloat64(h.r.mUp), testutil.ToFloat64(h.r.mStale))
	}
	if !strings.Contains(h.log.String(), "LDAP dizinine erişim var") {
		t.Error("toparlanma logu yok")
	}
}

func TestSIDResolveFailure(t *testing.T) {
	h := newHarness()
	h.d.sidDown = true
	id, err := h.r.Lookup(context.Background(), "ahmet")
	if err != nil {
		t.Fatal(err)
	}
	// Gruplar SID olarak yine de gelir; adlar boştur.
	if id.Stale || len(id.Groups) != 3 || id.Groups[1].SID != sidMuhasebe || id.Groups[1].Name != "" {
		t.Fatalf("%+v", id)
	}
}

func TestConcurrentLookupsCoalesce(t *testing.T) {
	h := newHarness()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := h.r.Lookup(context.Background(), "ahmet"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if h.d.lookups > 20 || h.d.lookups < 1 {
		t.Fatalf("lookups=%d", h.d.lookups)
	}
}
