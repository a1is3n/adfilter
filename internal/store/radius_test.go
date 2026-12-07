package store

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/policy"
)

func TestMaskUsername(t *testing.T) {
	for in, want := range map[string]string{"12345678901": "*******8901", "y12345": "**2345", "abcd": "****", "": "",
		"çğüşöıİ12": "*****ıİ12"} {
		if got := MaskUsername(in); got != want {
			t.Errorf("MaskUsername(%q) = %q, beklenen %q", in, got, want)
		}
	}
}

// RADIUS oturumu: yeni / tazeleme / grup değişimi; kişi kaydı; audit'te tam
// kullanıcı adı yok; Kerberos çakışması; silme kuralları.
func TestRadiusSessions(t *testing.T) {
	s, ctx := newStore(t)
	radius := Actor{Name: "radius:hotspot", RemoteAddr: "10.0.0.30"}
	ip := netip.MustParseAddr("10.99.0.5")
	now := time.Now().Truncate(time.Microsecond)
	rs := RadiusSession{IP: ip, Username: "12345678901", DisplayName: "Ayşe Yılmaz", Groups: []string{"radius:personel"}}

	v0 := version(t, s)
	ch, err := s.UpsertRadiusSession(ctx, radius, rs, now)
	if err != nil || !ch.Changed || !ch.Created || ch.Person.ID == 0 || ch.Person.DisplayName != "Ayşe Yılmaz" {
		t.Fatalf("yeni oturum: %+v %v", ch, err)
	}
	if version(t, s) != v0+1 {
		t.Fatal("yeni oturum sürümü artırmalı")
	}
	a := lastSessionAudit(t, s, ctx, "create")
	if a.Actor != "radius:hotspot" || strings.Contains(string(a.After), "12345678901") ||
		!strings.Contains(string(a.After), `"*******8901"`) || !strings.Contains(string(a.After), "radius:personel") {
		t.Fatalf("audit: %+v %s", a, a.After)
	}
	list, _ := s.ListSessions(ctx, now)
	if len(list) != 1 || list[0].Source != SourceRadius || list[0].Username != "12345678901" || len(list[0].Groups) != 1 ||
		list[0].Groups[0] != (policy.Group{Name: "radius:personel"}) {
		t.Fatalf("oturum (tam ad DB'de kalır): %+v", list)
	}

	// Tazeleme: sürüm artmaz, audit yazılmaz; boş display_name bilinen adı silmez.
	rs.DisplayName = ""
	ch, err = s.UpsertRadiusSession(ctx, radius, rs, now.Add(10*time.Second))
	if err != nil || ch.Changed || ch.Person.DisplayName != "Ayşe Yılmaz" || version(t, s) != v0+1 {
		t.Fatalf("tazeleme: %+v %v", ch, err)
	}
	if l, _ := s.ListSessions(ctx, now); !l[0].LastSeen.Equal(now.Add(10 * time.Second)) {
		t.Fatalf("last_seen tazelenmeli: %+v", l[0])
	}

	// Grup değişimi: sürüm artar, update audit'i.
	rs.Groups = []string{"radius:yuklenici"}
	if ch, err = s.UpsertRadiusSession(ctx, radius, rs, now.Add(20*time.Second)); err != nil || !ch.Changed || ch.Created {
		t.Fatalf("grup değişimi: %+v %v", ch, err)
	}
	if version(t, s) != v0+2 || !strings.Contains(string(lastSessionAudit(t, s, ctx, "update").Before), "radius:personel") {
		t.Fatal("grup değişimi sürümü artırmalı ve önceki hâli audit'e yazmalı")
	}
	people, err := s.LookupPeople(ctx, []string{"12345678901", "ahmet"})
	if err != nil || len(people) != 1 || people["12345678901"].ID != ch.Person.ID {
		t.Fatalf("kişiler: %+v %v", people, err)
	}
	if p, err := s.GetPerson(ctx, ch.Person.ID); err != nil || p.Username != "12345678901" || p.Groups[0] != "radius:yuklenici" {
		t.Fatalf("kişi: %+v %v", p, err)
	}

	// Kerberos çakışması: süresi dolmamış heartbeat oturumu ezilmez.
	kip := netip.MustParseAddr("10.99.0.9")
	s.UpsertSession(ctx, policy.Session{IP: kip, Username: "ahmet", LastSeen: now}, "heartbeat")
	v1 := version(t, s)
	if _, err := s.UpsertRadiusSession(ctx, radius, RadiusSession{IP: kip, Username: "y12345"}, now.Add(time.Minute)); !errors.Is(err, ErrOwnedByKerberos) {
		t.Fatalf("Kerberos oturumu ezilmemeli: %v", err)
	}
	if _, err := s.DeleteRadiusSession(ctx, radius, kip); !errors.Is(err, ErrOwnedByKerberos) {
		t.Fatalf("RADIUS token'ı heartbeat oturumunu silememeli: %v", err)
	}
	// Süresi dolmuş heartbeat kaydının üzerine yazılabilir.
	if ch, err := s.UpsertRadiusSession(ctx, radius, RadiusSession{IP: kip, Username: "y12345"}, now.Add(16*time.Minute)); err != nil || !ch.Created {
		t.Fatalf("süresi dolmuş heartbeat ezilebilmeli: %+v %v", ch, err)
	}
	if version(t, s) != v1+1 {
		t.Fatal("ezme sürümü artırmalı")
	}
	// Heartbeat RADIUS kaydının üzerine yazar (bugünkü davranış).
	if changed, err := s.UpsertSession(ctx, policy.Session{IP: kip, Username: "ahmet", LastSeen: now.Add(17 * time.Minute)}, "heartbeat"); err != nil || !changed {
		t.Fatalf("heartbeat RADIUS kaydını ezmeli: %v", err)
	}

	// Silme.
	p, err := s.DeleteRadiusSession(ctx, radius, ip)
	if err != nil || p.DisplayName != "Ayşe Yılmaz" {
		t.Fatalf("silme: %+v %v", p, err)
	}
	if d := lastSessionAudit(t, s, ctx, "delete"); strings.Contains(string(d.Before), "12345678901") {
		t.Fatalf("silme audit'inde tam ad: %s", d.Before)
	}
	if _, err := s.DeleteRadiusSession(ctx, radius, ip); !errors.Is(err, ErrNotFound) {
		t.Fatalf("olmayan oturum: %v", err)
	}
	// Kişi kaydı oturum bitince kalır; saklama süresinden sonra silinir.
	if n, err := s.PrunePeople(ctx, now.Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("yeni kişiler silinmemeli: %d %v", n, err)
	}
	if n, err := s.PrunePeople(ctx, now.Add(time.Hour)); err != nil || n != 2 {
		t.Fatalf("eski kişiler: %d %v", n, err)
	}
}

func lastSessionAudit(t *testing.T, s *Store, ctx context.Context, action string) AuditEntry {
	t.Helper()
	l, err := s.ListAudit(ctx, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range l {
		if a.Action == action && a.Entity == EntitySession {
			return a
		}
	}
	t.Fatalf("%s audit kaydı yok", action)
	return AuditEntry{}
}

func TestFoldName(t *testing.T) {
	for in, want := range map[string]string{"MEHMET DEMİR": "mehmet demir", "Ilgın ÇAĞLAYAN": "ilgin çağlayan", "İLKNUR": "ilknur",
		"ıvan IVAN": "ivan ivan", "Şükrü Güneş": "şükrü güneş", "Ahmet": "ahmet"} {
		if got := FoldName(in); got != want {
			t.Errorf("FoldName(%q) = %q, beklenen %q", in, got, want)
		}
	}
}

// Kişi araması: ad parçaları (Türkçe harf katlama, PG'deki adfilter_fold ile
// aynı sonuç), son 4 hane, ikisi birlikte; limit; LIKE kaçışı; indeksler.
func TestSearchPeople(t *testing.T) {
	s, ctx := newStore(t)
	radius := Actor{Name: "radius:hotspot"}
	now := time.Now()
	for i, p := range []struct{ user, name string }{
		{"11111114471", "MEHMET DEMİR"}, {"y24471", "Ilgın Çağlayan"}, {"33333331234", "İlknur Çetin"},
		{"44444445678", "Ayşe 100%_Yılmaz"}, {"AB12CD", "Kemal Yıldız"},
	} {
		if _, err := s.UpsertRadiusSession(ctx, radius, RadiusSession{IP: netip.AddrFrom4([4]byte{10, 30, 126, byte(i + 1)}),
			Username: p.user, DisplayName: p.name}, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		q    PersonQuery
		want []string
	}{
		{PersonQuery{Name: []string{"mehmet"}}, []string{"11111114471"}},
		{PersonQuery{Name: []string{"Mehmet", "DEMİR"}}, []string{"11111114471"}},
		{PersonQuery{Name: []string{"demir", "mehmet"}}, []string{"11111114471"}}, // sıra önemsiz
		{PersonQuery{Name: []string{"ILGIN"}}, []string{"y24471"}},
		{PersonQuery{Name: []string{"ılgın"}}, []string{"y24471"}},
		{PersonQuery{Name: []string{"ilknur"}}, []string{"33333331234"}},
		{PersonQuery{Name: []string{"çetİn"}}, []string{"33333331234"}},
		{PersonQuery{Name: []string{"ÇAĞ"}}, []string{"y24471"}},
		{PersonQuery{Last4: "4471"}, []string{"y24471", "11111114471"}}, // en son görülen önce
		{PersonQuery{Name: []string{"demir"}, Last4: "4471"}, []string{"11111114471"}},
		{PersonQuery{Name: []string{"demir"}, Last4: "1234"}, nil},
		{PersonQuery{Name: []string{"100%_y"}}, []string{"44444445678"}},
		{PersonQuery{Name: []string{"%"}}, []string{"44444445678"}}, // % joker değil
		{PersonQuery{Name: []string{"_"}}, []string{"44444445678"}},
		{PersonQuery{Name: []string{"yok"}}, nil},
		// Kullanıcı adı olduğu gibi saklanır; son 4 büyük/küçük harf duyarsız.
		{PersonQuery{Last4: "12CD"}, []string{"AB12CD"}},
		{PersonQuery{Last4: "12cd"}, []string{"AB12CD"}},
		{PersonQuery{Name: []string{"yıldız"}, Last4: "12cd"}, []string{"AB12CD"}},
		{PersonQuery{Name: []string{"meh", "demİr"}}, []string{"11111114471"}}, // kısa Türkçe parça
	} {
		got, more, err := s.SearchPeople(ctx, c.q, 10)
		if err != nil || more || !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v %v %v, beklenen %v", c.q, got, more, err, c.want)
		}
	}
	if got, more, err := s.SearchPeople(ctx, PersonQuery{Last4: "4471"}, 1); err != nil || !more || len(got) != 1 {
		t.Errorf("limit: %v %v %v", got, more, err)
	}
	// Bilinen ad boş display_name ile silinmez; arama sütunu da kalır.
	s.UpsertRadiusSession(ctx, radius, RadiusSession{IP: netip.MustParseAddr("10.99.0.1"), Username: "11111114471"}, now.Add(2*time.Hour))
	if got, _, _ := s.SearchPeople(ctx, PersonQuery{Name: []string{"mehmet"}}, 10); len(got) != 1 {
		t.Errorf("ad korunmalı: %v", got)
	}

	// Go ve PG katlaması aynı olmalı (tablo iki yerde).
	var pg string
	in := "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ abcçdefgğhıijklmnoöprsştuüvyz ÂÎÛ âîû É"
	if err := s.pool.QueryRow(ctx, "SELECT adfilter_fold($1)", in).Scan(&pg); err != nil || pg != FoldName(in) {
		t.Errorf("adfilter_fold = %q, FoldName = %q (%v)", pg, FoldName(in), err)
	}
	// Aramalar indeksli (seqscan kapalıyken indeks planı seçilmeli).
	for _, q := range []string{
		"SELECT id FROM radius_people WHERE name_fold LIKE '%mehmet%'",
		"SELECT id FROM radius_people WHERE adfilter_fold(right(username, 4)) = '4471'",
	} {
		var plan strings.Builder
		tx, _ := s.pool.Begin(ctx)
		tx.Exec(ctx, "SET LOCAL enable_seqscan = off")
		rows, err := tx.Query(ctx, "EXPLAIN "+q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var l string
			rows.Scan(&l)
			plan.WriteString(l + "\n")
		}
		rows.Close()
		tx.Rollback(ctx)
		if !strings.Contains(plan.String(), "radius_people_name_trgm") && !strings.Contains(plan.String(), "radius_people_last4") {
			t.Errorf("indeks kullanılmıyor: %s\n%s", q, plan.String())
		}
	}
}

func TestUpsertRadiusSessionValidates(t *testing.T) {
	s, ctx := newStore(t)
	radius := Actor{Name: "radius:hotspot", RemoteAddr: "10.0.0.30"}
	for _, u := range []string{"@misafir", "HOTSPOT\\", "  "} {
		rs := RadiusSession{IP: netip.MustParseAddr("10.99.0.40"), Username: u, DisplayName: "X"}
		if _, err := s.UpsertRadiusSession(ctx, radius, rs, time.Now()); !isValidation(err) {
			t.Errorf("%q: doğrulama hatası beklenirdi, %v", u, err)
		}
	}
	list, err := s.ListSessions(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(list, func(x Session) bool { return x.IP == netip.MustParseAddr("10.99.0.40") }) {
		t.Error("geçersiz oturum saklanmamalı")
	}
}

// SessionAt engelleme sayfasının tek IP sorgusudur: kayıt yok, geçerli oturum
// (kaynağıyla) ve süresi dolmuş oturum.
func TestSessionAt(t *testing.T) {
	s, ctx := newStore(t)
	now := time.Now().Truncate(time.Microsecond)
	ad, rad := netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("10.99.0.7")
	if _, ok, err := s.SessionAt(ctx, ad, now); err != nil || ok {
		t.Fatalf("kayıt yokken: %v %v", ok, err)
	}
	if _, err := s.UpsertSession(ctx, policy.Session{IP: ad, Username: "ahmet", UserSID: "S-1-5-21-1-2-3-1001",
		Groups: []policy.Group{{Name: "IT"}}, LastSeen: now}, "heartbeat"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertRadiusSession(ctx, Actor{Name: "radius:hotspot"}, RadiusSession{IP: rad, Username: "12345678901"}, now); err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.SessionAt(ctx, netip.MustParseAddr("::ffff:10.0.0.7"), now)
	if err != nil || !ok || a.Username != "ahmet" || a.Source == SourceRadius || len(a.Groups) != 1 || !a.ExpiresAt.After(now) {
		t.Fatalf("AD oturumu: %+v %v %v", a, ok, err)
	}
	if r, ok, err := s.SessionAt(ctx, rad, now); err != nil || !ok || r.Source != SourceRadius || r.Username != "12345678901" {
		t.Fatalf("RADIUS oturumu kaynağıyla dönmeli: %+v %v %v", r, ok, err)
	}
	if _, ok, err := s.SessionAt(ctx, ad, now.Add(48*time.Hour)); err != nil || ok {
		t.Fatalf("süresi dolmuş oturum dönmemeli: %v %v", ok, err)
	}
}

func TestPruneAudit(t *testing.T) {
	s, ctx := newStore(t)
	if err := s.RecordAudit(ctx, Actor{Name: "test"}, "search", "query_log", "", map[string]string{"user": "ahmet"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneAudit(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("saklama süresi içindeki kayıt silinmemeli: %d %v", n, err)
	}
	if n, err := s.PruneAudit(ctx, time.Now().Add(time.Minute)); err != nil || n == 0 {
		t.Fatalf("eski kayıtlar silinmeli: %d %v", n, err)
	}
}

func TestSourceURLCredentialsRejected(t *testing.T) {
	s, ctx := newStore(t)
	for _, u := range []string{"https://kullanici:parola@ayna.example/liste.txt", "https://kullanici@ayna.example/l.txt", "https:///yol"} {
		if _, err := s.CreateSource(ctx, Actor{Name: "test"}, SourceInput{Kind: SourceURL, Category: "deneme-kimlik", URL: u}); !isValidation(err) {
			t.Errorf("%s reddedilmeli: %v", u, err)
		}
	}
}
