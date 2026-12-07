package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/state"
	"github.com/a1is3n/adfilter/internal/testdb"
)

var admin = Actor{Name: "test-admin", RemoteAddr: "192.0.2.10"}

func newStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	return New(testdb.New(t)), context.Background()
}

func version(t *testing.T, s *Store) uint64 {
	t.Helper()
	v, err := s.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func isValidation(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

func isConflict(err error) bool {
	var ce *ConflictError
	return errors.As(err, &ce)
}

func TestSeed(t *testing.T) {
	s, ctx := newStore(t)
	// 1 + varsayılan blocklist kategorileri (00004): 17 UT1 + 2 Hagezi + liste
	// taşıma (00007, politika başına bir).
	if v := version(t, s); v != 21 {
		t.Fatalf("başlangıç sürümü 21 olmalı: %d", v)
	}
	srcs, err := s.ListSources(ctx)
	if err != nil || len(srcs) != 19 {
		t.Fatalf("varsayılan kaynaklar: %d %v", len(srcs), err)
	}
	zero := map[string]bool{}
	for _, src := range srcs {
		if src.Status != "new" || !src.Enabled || src.SHA256 != "" {
			t.Errorf("kaynak %s: %+v", src.Category, src)
		}
		c, _ := s.GetCategoryByName(ctx, src.Category)
		if c.BlockResponse == "zero_ip" {
			zero[src.Category] = true
		}
		want := 86400
		if src.Category == "hagezi-tif" {
			want = 21600
		}
		if src.IntervalSeconds != want {
			t.Errorf("%s aralığı %d", src.Category, src.IntervalSeconds)
		}
	}
	if len(zero) != 6 || !zero["publicite"] || !zero["hagezi-pro"] || !zero["hagezi-tif"] || !zero["malware"] ||
		!zero["phishing"] || !zero["cryptojacking"] {
		t.Errorf("0.0.0.0 cevaplı kategoriler: %v", zero)
	}
	st, err := s.GetSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.DefaultPolicy != 1 || st.Timezone != "Europe/Istanbul" || st.SessionTTL != 900 ||
		!slices.Equal(st.ExemptDomains, []string{"in-addr.arpa", "ip6.arpa"}) {
		t.Fatalf("başlangıç ayarları: %+v", st)
	}
	pols, _ := s.ListPolicies(ctx)
	if len(pols) != 1 || pols[0].Name != "Varsayılan" {
		t.Fatalf("başlangıç politikası: %+v", pols)
	}
	// Başlangıç durumu derlenebilir olmalı
	m, err := s.LoadModel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := (&state.Compiler{}).Build(m, time.Now()); err != nil {
		t.Fatalf("başlangıç durumu derlenemedi: %v", err)
	}
}

func TestPolicyRuleCRUD(t *testing.T) {
	s, ctx := newStore(t)
	if _, err := s.CreateCategory(ctx, admin, "Social", "Sosyal ağlar", false); err != nil {
		t.Fatal(err)
	}
	v0 := version(t, s)

	p, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: " Personel ", BlockedCategories: []string{"SOCIAL", "social"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Personel" || !slices.Equal(p.BlockedCategories, []string{"social"}) ||
		len(p.Whitelist) != 0 || p.BlockResponse != "nxdomain" {
		t.Fatalf("normalleştirme: %+v", p)
	}
	if version(t, s) != v0+1 {
		t.Fatal("politika oluşturma sürümü 1 artırmalı")
	}
	for _, d := range []string{"Business.Facebook.com", "*.ok.example"} {
		if _, err := s.CreateListEntry(ctx, admin, ListEntryInput{Kind: ListAllow, Domain: d, Scope: ScopePolicies, PolicyIDs: []uint32{p.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	if p, err = s.GetPolicy(ctx, p.ID); err != nil || !slices.Equal(p.Whitelist, []string{"business.facebook.com", "ok.example"}) {
		t.Fatalf("politikanın liste özeti: %+v %v", p, err)
	}

	r, err := s.CreateRule(ctx, admin, RuleInput{Type: "subnet", Selector: "10.1.2.3/16", PolicyID: p.ID,
		Schedule: &policy.ScheduleText{Days: []string{"pzt", "sal"}, Start: "08:00", End: "18:00"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Selector != "10.1.0.0/16" || r.Priority != 10 || !r.Enabled || r.Schedule == nil || r.Schedule.Start != "08:00" {
		t.Fatalf("kural: %+v", r)
	}
	r2, err := s.CreateRule(ctx, admin, RuleInput{Type: "group", Selector: "Muhasebe",
		SID: "s-1-5-21-1-2-3-1105", PolicyID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Priority != 20 || r2.SID != "S-1-5-21-1-2-3-1105" {
		t.Fatalf("sona ekleme/SID normalleştirme: %+v", r2)
	}

	// Geçersiz girdiler: hiçbiri kalıcı olmamalı
	vBefore := version(t, s)
	bad := []error{
		func() error {
			_, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "x", BlockedCategories: []string{"yok"}})
			return err
		}(),
		func() error {
			_, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "x", Blacklist: []string{"kotu.example"}})
			return err
		}(),
		func() error {
			_, err := s.CreateListEntry(ctx, admin, ListEntryInput{Kind: ListBlock, Domain: "a..b"})
			return err
		}(),
		func() error { _, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "  "}); return err }(),
		func() error {
			_, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "x", BlockResponse: "redirect"})
			return err
		}(),
		// block_page cevabı için block page adresi ayarlı değil (çapraz doğrulama)
		func() error {
			_, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "x", BlockResponse: "block_page"})
			return err
		}(),
		func() error {
			_, err := s.CreateRule(ctx, admin, RuleInput{Type: "user", Selector: "ahmet", PolicyID: 1, Locked: true})
			return err
		}(),
		func() error {
			_, err := s.CreateRule(ctx, admin, RuleInput{Type: "ip", Selector: "10.0.0.0/8", PolicyID: 1})
			return err
		}(),
		func() error {
			_, err := s.CreateRule(ctx, admin, RuleInput{Type: "group", Selector: "g", SID: "S-x", PolicyID: 1})
			return err
		}(),
		func() error {
			_, err := s.CreateRule(ctx, admin, RuleInput{Type: "user", Selector: "a", PolicyID: 1, Schedule: &policy.ScheduleText{Start: "9"}})
			return err
		}(),
	}
	for i, err := range bad {
		if !isValidation(err) {
			t.Errorf("geçersiz girdi %d: ValidationError bekleniyordu, got %v", i, err)
		}
	}
	// Var olmayan politikaya kural: çapraz doğrulama veya FK
	if _, err := s.CreateRule(ctx, admin, RuleInput{Type: "user", Selector: "a", PolicyID: 99}); err == nil {
		t.Error("var olmayan politikaya kural reddedilmeli")
	}
	if _, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "Personel"}); !isConflict(err) {
		t.Errorf("aynı adlı politika ConflictError vermeli: %v", err)
	}
	if version(t, s) != vBefore {
		t.Fatal("başarısız işlemler sürümü değiştirmemeli")
	}

	// Sürüm kontrollü güncelleme
	upd := PolicyInput{Name: "Personel", BlockedCategories: []string{}, BlockResponse: "zero_ip"}
	if _, err := s.UpdatePolicy(ctx, admin, p.ID, upd, p.Version+5); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("yanlış sürüm 409 olmalı: %v", err)
	}
	p2, err := s.UpdatePolicy(ctx, admin, p.ID, upd, p.Version)
	if err != nil || p2.Version != p.Version+1 || len(p2.BlockedCategories) != 0 {
		t.Fatalf("güncelleme: %+v %v", p2, err)
	}
	if _, err := s.UpdatePolicy(ctx, admin, 999, upd, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("olmayan politika 404 olmalı: %v", err)
	}
	if _, err := s.UpdateRule(ctx, admin, r.ID, RuleInput{Type: "subnet", Selector: "10.1.0.0/16", PolicyID: p.ID}, r.Version+1); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("kural sürüm çakışması: %v", err)
	}
	r3, err := s.UpdateRule(ctx, admin, r.ID, RuleInput{Type: "subnet", Selector: "10.1.0.0/16", PolicyID: p.ID, Comment: "x"}, r.Version)
	if err != nil || r3.Priority != r.Priority || r3.Schedule != nil || r3.Comment != "x" {
		t.Fatalf("kural güncelleme önceliği korumalı: %+v %v", r3, err)
	}

	// Kullanımdaki politika/kategori silinemez
	if err := s.DeletePolicy(ctx, admin, p.ID); !isConflict(err) {
		t.Fatalf("kuralda kullanılan politika silinmemeli: %v", err)
	}
	if err := s.DeletePolicy(ctx, admin, 1); !isConflict(err) {
		t.Fatalf("varsayılan politika silinmemeli: %v", err)
	}
	if _, err := s.UpdatePolicy(ctx, admin, p.ID, PolicyInput{Name: "Personel", BlockedCategories: []string{"social"}}, 0); err != nil {
		t.Fatal(err)
	}
	cats, _ := s.ListCategories(ctx)
	var social Category
	for _, c := range cats {
		if c.Name == "social" {
			social = c
		}
	}
	if err := s.DeleteCategory(ctx, admin, social.ID); !isConflict(err) {
		t.Fatalf("politikada kullanılan kategori silinmemeli: %v", err)
	}
	if err := s.DeleteRule(ctx, admin, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdatePolicy(ctx, admin, p.ID, PolicyInput{Name: "Personel"}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePolicy(ctx, admin, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCategory(ctx, admin, social.ID); err != nil {
		t.Fatal(err)
	}

	// Audit kayıtları aktör adını taşır
	audit, err := s.ListAudit(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) < 8 {
		t.Fatalf("audit kayıtları eksik: %d", len(audit))
	}
	for _, a := range audit {
		if a.Actor != "test-admin" || a.RemoteAddr != "192.0.2.10" {
			t.Fatalf("audit aktörü: %+v", a)
		}
	}
	if audit[0].Action != "delete" || audit[0].Entity != EntityCategory || audit[0].Before == nil || audit[0].After != nil {
		t.Fatalf("son audit kaydı: %+v", audit[0])
	}
}

func TestSettingsValidation(t *testing.T) {
	s, ctx := newStore(t)
	cur, _ := s.GetSettings(ctx)
	st := cur.Settings
	st.DefaultPolicy = 42
	if _, err := s.UpdateSettings(ctx, admin, st, 0); !isValidation(err) {
		t.Fatalf("tanımsız varsayılan politika reddedilmeli: %v", err)
	}
	for name, mod := range map[string]func(*state.Settings){
		"saat dilimi":   func(s *state.Settings) { s.Timezone = "Avrupa/Yok" },
		"oturum süresi": func(s *state.Settings) { s.SessionTTL = 30 },
		"engel TTL":     func(s *state.Settings) { v := uint32(90000); s.BlockTTL = &v },
		"paylaşılan":    func(s *state.Settings) { s.SharedHosts = []string{"10.0.0.300"} },
		"muaf domain":   func(s *state.Settings) { s.ExemptDomains = []string{"a..b"} },
	} {
		st = cur.Settings
		mod(&st)
		if _, err := s.UpdateSettings(ctx, admin, st, 0); !isValidation(err) {
			t.Errorf("%s reddedilmeli: %v", name, err)
		}
	}
	st = cur.Settings
	st.BlockPageIPv4 = "10.0.0.10"
	st.ExemptDomains = []string{"Corp.Local", "in-addr.arpa"}
	out, err := s.UpdateSettings(ctx, admin, st, cur.Version)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.ExemptDomains, []string{"corp.local", "in-addr.arpa"}) || out.Version != cur.Version+1 {
		t.Fatalf("ayarlar: %+v", out)
	}
	if _, err := s.UpdateSettings(ctx, admin, st, cur.Version); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("eski sürümle güncelleme 409 olmalı: %v", err)
	}
	// Block page adresi artık var: block_page politikası oluşturulabilir
	if _, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "Sayfa", BlockResponse: "block_page"}); err != nil {
		t.Fatal(err)
	}
	// ... ve adres kaldırılamaz
	st.BlockPageIPv4 = ""
	if _, err := s.UpdateSettings(ctx, admin, st, 0); !isValidation(err) {
		t.Fatalf("kullanımdaki block page adresi kaldırılamamalı: %v", err)
	}
	st.SessionTTL = 10
	if _, err := s.UpdateSettings(ctx, admin, st, 0); !isValidation(err) {
		t.Fatalf("çok kısa oturum süresi reddedilmeli: %v", err)
	}
}

func TestReorderRules(t *testing.T) {
	s, ctx := newStore(t)
	var ids []uint32
	for _, sel := range []string{"a", "b", "c"} {
		r, err := s.CreateRule(ctx, admin, RuleInput{Type: "user", Selector: sel, PolicyID: 1})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	_, etag, err := s.ListRules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReorderRules(ctx, admin, ids, ""); !errors.Is(err, ErrPreconditionNeed) {
		t.Fatalf("If-Match yoksa 428: %v", err)
	}
	if _, _, err := s.ReorderRules(ctx, admin, ids[:2], etag); !isValidation(err) {
		t.Fatalf("eksik liste: %v", err)
	}
	if _, _, err := s.ReorderRules(ctx, admin, []uint32{ids[0], ids[0], ids[1]}, etag); !isValidation(err) {
		t.Fatalf("tekrarlanan id: %v", err)
	}

	v0 := version(t, s)
	newOrder := []uint32{ids[2], ids[0], ids[1]}
	rules, etag2, err := s.ReorderRules(ctx, admin, newOrder, etag)
	if err != nil {
		t.Fatal(err)
	}
	if etag2 == etag || rules[0].ID != ids[2] || rules[0].Priority != 10 || rules[2].Priority != 30 {
		t.Fatalf("yeni sıra: %+v", rules)
	}
	if v := version(t, s); v != v0+3 {
		t.Fatalf("üç kuralın önceliği değişti, sürüm +3 olmalı: %d -> %d", v0, v)
	}

	// Eski ETag ile ikinci düzenleme çakışır (eşzamanlı düzenleme)
	if _, _, err := s.ReorderRules(ctx, admin, ids, etag); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("eski ETag 409 olmalı: %v", err)
	}
	// Araya giren başka bir kural değişikliği de ETag'i bozar
	if _, err := s.UpdateRule(ctx, admin, ids[0], RuleInput{Type: "user", Selector: "a2", PolicyID: 1}, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReorderRules(ctx, admin, newOrder, etag2); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("araya giren değişiklik 409 olmalı: %v", err)
	}
	// Aynı sıra tekrar uygulanırsa sürüm artmaz
	_, etag3, _ := s.ListRules(ctx)
	v1 := version(t, s)
	if _, _, err := s.ReorderRules(ctx, admin, newOrder, etag3); err != nil {
		t.Fatal(err)
	}
	if version(t, s) != v1 {
		t.Fatal("değişmeyen sıra sürümü artırmamalı")
	}
}

func TestChanges(t *testing.T) {
	s, ctx := newStore(t)
	full, err := s.Changes(ctx, 0)
	if err != nil || !full.Full || len(full.Policies) != 1 || full.Settings == nil {
		t.Fatalf("tam snapshot: %+v %v", full, err)
	}
	if d, _ := s.Changes(ctx, full.Version); d.Full || !d.Empty() {
		t.Fatalf("güncel sürümde boş delta beklenir: %+v", d)
	}

	cat, _ := s.CreateCategory(ctx, admin, "ads", "", false)
	v1 := version(t, s)
	p, _ := s.CreatePolicy(ctx, admin, PolicyInput{Name: "P", BlockedCategories: []string{"ads"}})
	r, _ := s.CreateRule(ctx, admin, RuleInput{Type: "ip", Selector: "10.0.0.5", PolicyID: p.ID})
	s.UpdatePolicy(ctx, admin, p.ID, PolicyInput{Name: "P2", BlockedCategories: []string{"ads"}}, 0)
	s.DeleteRule(ctx, admin, r.ID)

	d, err := s.Changes(ctx, v1)
	if err != nil {
		t.Fatal(err)
	}
	if d.Full || d.Version != version(t, s) {
		t.Fatalf("delta bekleniyordu: %+v", d)
	}
	// Politika iki kez değişti ama deltada bir kez, güncel hâliyle
	if len(d.Policies) != 1 || d.Policies[0].Name != "P2" || len(d.Rules) != 0 ||
		!slices.Equal(d.DeletedRules, []uint32{r.ID}) || len(d.Categories) != 0 {
		t.Fatalf("delta içeriği: %+v", d)
	}

	// Delta modele uygulanınca tam snapshot ile aynı sonucu verir
	m := state.NewModel()
	m.Apply(full)
	d0, _ := s.Changes(ctx, full.Version)
	m.Apply(d0)
	want, _ := s.LoadModel(ctx)
	if m.Version != want.Version || len(m.Policies) != len(want.Policies) || m.Policies[p.ID].Name != "P2" ||
		len(m.Rules) != 0 || m.Categories[cat.ID].Name != "ads" {
		t.Fatalf("delta uygulanmış model tam snapshot ile uyuşmuyor:\n%+v\n%+v", m, want)
	}

	// Günlük budanırsa eski sürümler tam snapshot alır
	if _, err := s.PruneChanges(ctx, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.Changes(ctx, v1); !d.Full {
		t.Fatal("budanmış aralık için tam snapshot beklenir")
	}
	if d, _ := s.Changes(ctx, version(t, s)+100); !d.Full {
		t.Fatal("ileride olan sürüm için tam snapshot beklenir")
	}
	// Budamadan sonraki ilk değişiklik yine delta olarak alınabilir
	cur := version(t, s)
	s.CreateCategory(ctx, admin, "x", "", false)
	if d, _ := s.Changes(ctx, cur); d.Full || len(d.Categories) != 1 {
		t.Fatalf("budama sonrası delta: %+v", d)
	}
}

func TestSessions(t *testing.T) {
	s, ctx := newStore(t)
	ip := netip.MustParseAddr("::ffff:10.0.0.7")
	now := time.Now().Truncate(time.Microsecond)
	sess := policy.Session{IP: ip, Username: "ahmet", Groups: []policy.Group{{Name: "IT", SID: "S-1-5-21-1-2-3-500"}}, LastSeen: now}

	v0 := version(t, s)
	if changed, err := s.UpsertSession(ctx, sess, "heartbeat"); err != nil || !changed {
		t.Fatalf("yeni oturum: changed=%v err=%v", changed, err)
	}
	if version(t, s) != v0+1 {
		t.Fatal("yeni oturum sürümü artırmalı")
	}
	sess.LastSeen = now.Add(time.Minute)
	if changed, _ := s.UpsertSession(ctx, sess, "heartbeat"); changed || version(t, s) != v0+1 {
		t.Fatal("yalnızca last_seen değişikliği sürümü artırmamalı")
	}
	sess.Groups = append(sess.Groups, policy.Group{Name: "Muhasebe"})
	if changed, _ := s.UpsertSession(ctx, sess, "heartbeat"); !changed || version(t, s) != v0+2 {
		t.Fatal("grup değişikliği sürümü artırmalı")
	}
	if _, err := s.UpsertSession(ctx, policy.Session{IP: ip, Username: " "}, "heartbeat"); !isValidation(err) {
		t.Fatalf("boş kullanıcı reddedilmeli: %v", err)
	}

	d, _ := s.Changes(ctx, v0)
	if len(d.Sessions) != 1 || d.Sessions[0].IP.String() != "10.0.0.7" || len(d.Sessions[0].Groups) != 2 {
		t.Fatalf("oturum deltası: %+v", d.Sessions)
	}

	// Touch: sürüm artmaz, last_seen ilerler (geri gitmez)
	later := now.Add(5 * time.Minute)
	s.TouchSessions(ctx, []state.Touch{{IP: netip.MustParseAddr("10.0.0.7"), LastSeen: later}})
	s.TouchSessions(ctx, []state.Touch{{IP: netip.MustParseAddr("10.0.0.7"), LastSeen: now}})
	list, _ := s.ListSessions(ctx, later)
	if len(list) != 1 || !list[0].LastSeen.Equal(later) || !list[0].ExpiresAt.Equal(later.Add(15*time.Minute)) {
		t.Fatalf("touch: %+v", list)
	}
	if version(t, s) != v0+2 {
		t.Fatal("touch sürümü artırmamalı")
	}
	if l, _ := s.ListSessions(ctx, later.Add(16*time.Minute)); len(l) != 0 {
		t.Fatal("süresi dolmuş oturum listelenmemeli")
	}

	if err := s.DeleteSession(ctx, admin, ip); err != nil {
		t.Fatal(err)
	}
	d, _ = s.Changes(ctx, v0+2)
	if len(d.DeletedSessions) != 1 {
		t.Fatalf("silme deltası: %+v", d)
	}
	if err := s.DeleteSession(ctx, admin, ip); !errors.Is(err, ErrNotFound) {
		t.Fatalf("olmayan oturum 404: %v", err)
	}

	s.UpsertSession(ctx, policy.Session{IP: netip.MustParseAddr("10.0.0.8"), Username: "veli", LastSeen: now}, "heartbeat")
	if n, err := s.ExpireSessions(ctx, now.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("expire n=%d err=%v", n, err)
	}
}

func TestNodeTokens(t *testing.T) {
	s, ctx := newStore(t)
	tok, plain, err := s.CreateNodeToken(ctx, admin, "dns1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "adfn_") || tok.Name != "dns1" || tok.CreatedBy != "test-admin" {
		t.Fatalf("token: %+v %q", tok, plain)
	}
	// Düz token veritabanında yok
	var n int
	s.Pool().QueryRow(ctx, "SELECT count(*) FROM node_tokens WHERE position($1::bytea in token_hash) > 0 OR encode(token_hash, 'escape') LIKE '%' || $2 || '%'",
		[]byte(plain), plain[len(plain)-20:]).Scan(&n)
	if n != 0 {
		t.Fatal("token düz metin olarak saklanmamalı")
	}
	id, err := s.AuthenticateNode(ctx, plain)
	if err != nil || id.Name != "dns1" || id.TokenID != tok.ID {
		t.Fatalf("doğrulama: %+v %v", id, err)
	}
	flipped := plain[:len(plain)-1] + "A"
	if plain[len(plain)-1] == 'A' {
		flipped = plain[:len(plain)-1] + "B"
	}
	for _, bad := range []string{"", "adfn_", "adfn_x_y", plain + "x", flipped, "adfn_999_" + plain[len("adfn_1_"):]} {
		if _, err := s.AuthenticateNode(ctx, bad); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%q reddedilmeli: %v", bad, err)
		}
	}
	if _, _, err := s.CreateNodeToken(ctx, admin, "dns1"); !isConflict(err) {
		t.Fatalf("aynı ad: %v", err)
	}
	if _, _, err := s.CreateNodeToken(ctx, admin, "geçersiz ad"); !isValidation(err) {
		t.Fatalf("geçersiz ad: %v", err)
	}
	if err := s.RevokeNodeToken(ctx, admin, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateNode(ctx, plain); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("iptal edilen token reddedilmeli")
	}
	if ok, _ := s.TokenActive(ctx, tok.ID); ok {
		t.Fatal("TokenActive false olmalı")
	}
	if err := s.RevokeNodeToken(ctx, admin, tok.ID); !isConflict(err) {
		t.Fatalf("ikinci iptal: %v", err)
	}
}

func TestDeleteOwnSession(t *testing.T) {
	s, ctx := newStore(t)
	ip := netip.MustParseAddr("10.0.0.5")
	sess := policy.Session{IP: ip, Username: "ahmet", UserSID: "S-1-5-21-1-2-3-1104", LastSeen: time.Now()}
	if err := s.DeleteOwnSession(ctx, ip, "ahmet", sess.UserSID, "heartbeat"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("oturum yokken: %v", err)
	}
	if _, err := s.UpsertSession(ctx, sess, "heartbeat"); err != nil {
		t.Fatal(err)
	}
	v := version(t, s)
	// Farklı SID (aynı ad bile olsa) sahip sayılmaz.
	for _, c := range [][2]string{{"veli", "S-1-5-21-1-2-3-1105"}, {"ahmet", "S-1-5-21-1-2-3-1105"}, {"veli", ""}} {
		if err := s.DeleteOwnSession(ctx, ip, c[0], c[1], "heartbeat"); !errors.Is(err, ErrNotOwner) {
			t.Errorf("%v: ErrNotOwner bekleniyordu, gelen %v", c, err)
		}
	}
	if version(t, s) != v {
		t.Fatal("reddedilen logoff sürümü artırmamalı")
	}
	// SID bilinmiyorsa ad karşılaştırılır.
	if err := s.DeleteOwnSession(ctx, ip, `EXAMPLE\Ahmet`, "", "heartbeat"); err != nil {
		t.Fatal(err)
	}
	if version(t, s) != v+1 {
		t.Fatal("logoff sürümü artırmalı")
	}
	if ss, _ := s.ListSessions(ctx, time.Now()); len(ss) != 0 {
		t.Fatalf("oturum silinmedi: %+v", ss)
	}
}

func TestDirectoryUser(t *testing.T) {
	s, ctx := newStore(t)
	if _, err := s.GetDirectoryUser(ctx, "ahmet"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("yokken: %v", err)
	}
	t0 := time.Now().Truncate(time.Microsecond)
	u := DirectoryUser{Username: "Ahmet", UserSID: "S-1-5-21-1-2-3-1104", FetchedAt: t0,
		Groups: []policy.Group{{SID: "S-1-5-21-1-2-3-1106", Name: "Muhasebe"}}}
	if err := s.SaveDirectoryUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	// Daha eski bir kayıt yenisinin üzerine yazmaz.
	old := u
	old.FetchedAt, old.Groups = t0.Add(-time.Hour), nil
	if err := s.SaveDirectoryUser(ctx, old); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDirectoryUser(ctx, `EXAMPLE\ahmet`)
	if err != nil || got.Username != "ahmet" || !got.FetchedAt.Equal(t0) || len(got.Groups) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if n, err := s.PruneDirectoryUsers(ctx, t0.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
}

// Politika listesi varsayılan politikayı işaretler (panel rozeti).
func TestListPoliciesDefault(t *testing.T) {
	s, ctx := newStore(t)
	p, err := s.CreatePolicy(ctx, admin, PolicyInput{Name: "İkinci"})
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := s.GetSettings(ctx)
	st := cur.Settings
	st.DefaultPolicy = p.ID
	if _, err := s.UpdateSettings(ctx, admin, st, 0); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.ListPolicies(ctx)
	for _, x := range ps {
		if x.IsDefault != (x.ID == p.ID) {
			t.Errorf("%d: is_default=%v", x.ID, x.IsDefault)
		}
	}
}

// Koşullu yönlendirme ve dış DNS doğrulaması; sistem domainleri eklenemez.
func TestSettingsForwarders(t *testing.T) {
	s, ctx := newStore(t)
	s.SystemForwardDomains = []string{"example.internal", "10.in-addr.arpa"}
	cur, _ := s.GetSettings(ctx)
	if !slices.Equal(cur.SystemForwarders, s.SystemForwardDomains) {
		t.Errorf("sistem kayıtları: %v", cur.SystemForwarders)
	}
	for name, fw := range map[string][]state.Forwarder{
		"sistem domaini":    {{Domain: "example.internal", Servers: []string{"10.0.0.1"}}},
		"sistem alt adı":    {{Domain: "dc.example.internal", Servers: []string{"10.0.0.1"}}},
		"sistem ters bölge": {{Domain: "5.10.in-addr.arpa", Servers: []string{"10.0.0.1"}}},
		"genel sonek":       {{Domain: "com.tr", Servers: []string{"10.0.0.1"}}},
		"sunucusuz":         {{Domain: "ortak.example"}},
		"tekrar":            {{Domain: "ortak.example", Servers: []string{"10.0.0.1"}}, {Domain: "Ortak.example.", Servers: []string{"10.0.0.2"}}},
		"ad sunucu":         {{Domain: "ortak.example", Servers: []string{"dns.ortak.example"}}},
	} {
		st := cur.Settings
		st.Forwarders = fw
		if _, err := s.UpdateSettings(ctx, admin, st, 0); !isValidation(err) {
			t.Errorf("%s reddedilmeli: %v", name, err)
		}
	}
	st := cur.Settings
	st.Upstreams = []string{"1.1.1.1", "9.9.9.9", "8.8.8.8", "8.8.4.4", "1.0.0.1"}
	if _, err := s.UpdateSettings(ctx, admin, st, 0); !isValidation(err) {
		t.Errorf("5 dış DNS reddedilmeli: %v", err)
	}
	st.Upstreams = []string{"1.1.1.1", "9.9.9.9:53"}
	st.Forwarders = []state.Forwarder{{Domain: "z.example.com", Servers: []string{"10.0.0.2"}},
		{Domain: "Ortak.Example.", Servers: []string{"10.50.0.10", "10.50.0.11:5353"}}}
	out, err := s.UpdateSettings(ctx, admin, st, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.Upstreams, []string{"1.1.1.1:53", "9.9.9.9:53"}) || len(out.Forwarders) != 2 ||
		out.Forwarders[0].Domain != "ortak.example" || !slices.Equal(out.Forwarders[0].Servers, []string{"10.50.0.10:53", "10.50.0.11:5353"}) {
		t.Errorf("ayarlar: %+v %+v", out.Upstreams, out.Forwarders)
	}
}

func TestCategoryLimit(t *testing.T) {
	s, ctx := newStore(t)
	created := 0
	var last error
	for i := 0; i < domain.MaxCategories+1; i++ {
		if _, last = s.CreateCategory(ctx, admin, fmt.Sprintf("k%03d", i), "", false); last != nil {
			break
		}
		created++
	}
	// Başlangıç kategorileri ve yerleşikler (filter.BuiltinCategories) de indekste yer tutar.
	if !isValidation(last) || created+len(filter.BuiltinCategories) > domain.MaxCategories || created < domain.MaxCategories/2 {
		t.Fatalf("%d kategori yazıldı, son hata %v", created, last)
	}
	// Mevcut durum düğümlerin indeksine sığmalı.
	m, err := s.LoadModel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := (&state.Compiler{}).Build(m, time.Now()); err != nil {
		t.Fatalf("sınırdaki durum derlenemedi: %v", err)
	}
}
