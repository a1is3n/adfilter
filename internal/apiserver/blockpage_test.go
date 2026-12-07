package apiserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

// raw, bağlantıyı 127.0.0.1'e açıp Host başlığı ve TLS SNI'yi ayrı ayrı
// verebilen bir istemcidir (tarayıcının engellenen bir ada gitmesinin karşılığı).
func (e *env) raw(scheme, host, sni, method, path string, hdr map[string]string) (*http.Response, string) {
	e.t.Helper()
	addr := e.app.APIAddr.String()
	if scheme == "http" {
		addr = e.app.HTTPAddr.String()
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}} //nolint:gosec // test
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(method, scheme+"://"+addr+path, strings.NewReader("{}"))
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func startBlockPageApp(t *testing.T) *env {
	t.Helper()
	e := startAppWith(t, func(c *Config) {
		c.Web.Hosts = []string{"127.0.0.1", "filtre.example.internal"}
		c.HTTPListen = "127.0.0.1:0"
	})
	ctx := context.Background()
	st := e.app.Store
	sys := store.Actor{Name: "test"}
	// Varsayılan "gambling" kategorisi (UT1: kumar) ve block_page cevaplı politika.
	cat, err := st.GetCategoryByName(ctx, "gambling")
	if err != nil {
		t.Fatal(err)
	}
	sha, n, _ := e.app.Blobs.Put([]string{"bet.example"})
	st.SetCategoryList(ctx, sys, cat.ID, sha, n)
	doc, _ := st.GetSettings(ctx)
	set := doc.Settings
	set.BlockPageIPv4, set.BlockPageHost = "10.0.0.10", "filtre.example.internal"
	if _, err := st.UpdateSettings(ctx, sys, set, 0); err != nil {
		t.Fatal(err)
	}
	pol, err := st.CreatePolicy(ctx, sys, store.PolicyInput{Name: "Personel", BlockedCategories: []string{"gambling"},
		BlockResponse: "block_page"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "ip", Selector: "127.0.0.1", PolicyID: pol.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertSession(ctx, policy.Session{IP: mustAddr("127.0.0.1"), Username: "ahmet", LastSeen: time.Now()}, "heartbeat"); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestBlockPage(t *testing.T) {
	e := startBlockPageApp(t)

	res, body := e.raw("https", "bet.example", "bet.example", "GET", "/herhangi/yol?x=1", nil)
	if res.StatusCode != 403 || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("engelleme sayfası: %d %s", res.StatusCode, res.Header)
	}
	for _, want := range []string{"bet.example", "kumar (gambling)", "IP kuralı: 127.0.0.1", "Personel", "<dd>ahmet</dd>", "127.0.0.1"} {
		if !strings.Contains(body, want) {
			t.Errorf("sayfada %q yok", want)
		}
	}
	if strings.Contains(body, "mailto:") {
		t.Errorf("iletişim adresi ayarlanmadan erişim talebi bağlantısı olmamalı")
	}
	if res.Header.Get("Set-Cookie") != "" || res.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("engelleme sayfası çerez veya HSTS göndermemeli: %v", res.Header)
	}
	// CSP: satır içi stil yalnızca özetiyle izinli; script yok.
	csp := res.Header.Get("Content-Security-Policy")
	m := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("stil yok")
	}
	h := sha256.Sum256([]byte(m[1]))
	if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(h[:])+"'") || !strings.Contains(csp, "default-src 'none'") ||
		strings.Contains(body, "<script") {
		t.Errorf("CSP stil özetiyle eşleşmeli: %s", csp)
	}
	// HTTP (80): sertifika uyarısı olmadan aynı sayfa.
	if res, body := e.raw("http", "bet.example", "", "GET", "/", nil); res.StatusCode != 403 || !strings.Contains(body, "kumar (gambling)") {
		t.Errorf("HTTP engelleme sayfası: %d", res.StatusCode)
	}
	// Engelli olmayan ad: açıklayıcı not.
	if _, body := e.raw("https", "serbest.example", "serbest.example", "GET", "/", nil); !strings.Contains(body, "engelli görünmüyor") {
		t.Error("engelli olmayan ad için not gösterilmeli")
	}

	// Çok kullanıcılı IP'de kullanıcı adı gösterilmez; adres ayarlardan değişir.
	ctx := context.Background()
	doc, _ := e.app.Store.GetSettings(ctx)
	set := doc.Settings
	set.SharedHosts = []string{"127.0.0.1"}
	set.BlockPageContact = "bt-destek@example.com"
	if _, err := e.app.Store.UpdateSettings(ctx, store.Actor{Name: "test"}, set, 0); err != nil {
		t.Fatal(err)
	}
	_, body = e.raw("https", "bet.example", "bet.example", "GET", "/", nil)
	if strings.Contains(body, "<dd>ahmet</dd>") ||
		!strings.Contains(body, "mailto:bt-destek@example.com?subject=Eri%C5%9Fim%20talebi:%20bet.example%20%28kumar%20%28gambling%29%29") {
		t.Errorf("çok kullanıcılı IP: kullanıcı gizlenmeli, erişim talebi bağlantısı ayarlardaki adrese gitmeli")
	}
	// mailto gövdesi IP içerir (kullanıcı gizli).
	mail := regexp.MustCompile(`href="(mailto:[^"]+)"`).FindStringSubmatch(body)
	if mail == nil {
		t.Fatal("mailto yok")
	}
	u, _ := url.Parse(strings.ReplaceAll(mail[1], "&amp;", "&"))
	if bodyText := u.Query().Get("body"); strings.Contains(bodyText, "Kullanıcı: ahmet") || !strings.Contains(bodyText, "IP: 127.0.0.1") {
		t.Errorf("mailto gövdesi: %q", bodyText)
	}
	set.BlockPageContact = "geçersiz adres"
	if _, err := e.app.Store.UpdateSettings(ctx, store.Actor{Name: "test"}, set, 0); err == nil {
		t.Error("geçersiz e-posta reddedilmeli")
	}
	// Hız sınırı: aynı IP'den dakikada 60'tan fazla istek veritabanına gitmez ama
	// sayfa yine üretilir (domain, IP ve iletişim adresi; açıklama yok).
	for i := 0; i < 70; i++ {
		e.raw("https", "bet.example", "bet.example", "GET", "/", nil)
	}
	res, body = e.raw("https", "bet.example", "bet.example", "GET", "/", nil)
	if res.StatusCode != 403 || !strings.Contains(body, "bet.example") || !strings.Contains(body, "mailto:bt-destek@example.com") ||
		strings.Contains(body, "kumar (gambling)") {
		t.Errorf("sınır aşımında açıklamasız sayfa bekleniyordu: %d", res.StatusCode)
	}
}

// Panel, API, giriş, heartbeat ve çerezler başka bir Host veya SNI ile asla
// çalışmaz; panel adına 80'den gelen istek HTTPS'e yönlendirilir.
func TestPanelOnlyOnPanelHost(t *testing.T) {
	e := startBlockPageApp(t)
	auth := map[string]string{"Authorization": "Bearer " + adminToken}
	cookie := map[string]string{"Cookie": "__Host-adfilter_session=herhangi", "Authorization": "Bearer " + adminToken}

	// Panel adı: API çalışır.
	if res, body := e.raw("https", "filtre.example.internal", "filtre.example.internal", "GET", "/api/v1/state", auth); res.StatusCode != 200 ||
		!strings.Contains(body, "version") {
		t.Fatalf("panel adı: %d %s", res.StatusCode, body)
	}
	cases := []struct {
		name, host, sni, method, path string
		hdr                           map[string]string
	}{
		{"başka Host, API + token", "bet.example", "bet.example", "GET", "/api/v1/state", auth},
		{"başka Host, çerez", "bet.example", "bet.example", "GET", "/api/auth/me", cookie},
		{"başka Host, giriş", "evil.example", "evil.example", "POST", "/api/auth/login", nil},
		{"başka Host, SSO", "evil.example", "evil.example", "GET", "/api/auth/sso", nil},
		{"başka Host, heartbeat", "evil.example", "evil.example", "GET", "/api/heartbeat", nil},
		{"başka Host, arayüz", "evil.example", "evil.example", "GET", "/kurallar", nil},
		{"panel Host'u, başka SNI", "filtre.example.internal", "evil.example", "GET", "/api/v1/state", auth},
		{"başka Host, panel SNI'si", "evil.example", "filtre.example.internal", "GET", "/api/v1/state", auth},
		{"Host'suz IP (panel adı değil)", "10.0.0.10", "", "GET", "/api/v1/state", auth},
		{"başka Host, health", "evil.example", "evil.example", "GET", "/readyz", nil},
	}
	for _, c := range cases {
		res, body := e.raw("https", c.host, c.sni, c.method, c.path, c.hdr)
		if res.StatusCode != 403 || !strings.Contains(body, "Bu siteye erişim engellendi") || strings.Contains(body, `"version"`) {
			t.Errorf("%s: %d %.80s", c.name, res.StatusCode, body)
		}
		if res.Header.Get("Set-Cookie") != "" || res.Header.Get("WWW-Authenticate") != "" {
			t.Errorf("%s: çerez/kimlik başlığı olmamalı: %v", c.name, res.Header)
		}
	}
	// Yerel sağlık denetimi (konteyner healthcheck'i 127.0.0.1'e gider).
	if res, _ := e.raw("https", "localhost", "", "GET", "/readyz", nil); res.StatusCode != 200 {
		t.Errorf("yerel readyz: %d", res.StatusCode)
	}
	// 80: panel adı HTTPS'e yönlendirilir (yol korunur), API cevaplanmaz.
	res, _ := e.raw("http", "filtre.example.internal", "", "GET", "/api/v1/state?x=1", auth)
	if res.StatusCode != 301 || res.Header.Get("Location") != "https://filtre.example.internal/api/v1/state?x=1" {
		t.Errorf("80 yönlendirme: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.raw("http", "filtre.example.internal:80", "", "GET", "/", nil); res.Header.Get("Location") != "https://filtre.example.internal/" {
		t.Errorf("port'lu Host: %s", res.Header.Get("Location"))
	}
}

// Kategori listesi dosyası kaybolursa simülasyon ve heartbeat'in politika
// hesabı hata vermez; kategori eşleşmez ve metrikte görünür.
func TestMissingListFile(t *testing.T) {
	e := startBlockPageApp(t)
	ctx := context.Background()
	cat, _ := e.app.Store.GetCategoryByName(ctx, "gambling")
	sim := func() map[string]any {
		t.Helper()
		r := e.do("POST", "/api/v1/simulate", map[string]string{"ip": "127.0.0.1", "domain": "bet.example"})
		if r.code != 200 {
			t.Fatalf("simülasyon: %d %s", r.code, r.body)
		}
		var out map[string]any
		r.json(t, &out)
		return out
	}
	if sim()["action"] != "block" {
		t.Fatal("liste varken engellenmeli")
	}
	if err := os.Remove(filepath.Join(e.app.Blobs.Dir, cat.SHA256+".gz")); err != nil {
		t.Fatal(err)
	}
	// Bellekteki indeks dosya silinse de geçerlidir; indeks yeniden kurulunca
	// (API yeniden başlarken veya başka bir liste değişince) dosya aranır.
	sys := store.Actor{Name: "test"}
	ek, _ := e.app.Store.CreateCategory(ctx, sys, "ek", "", false)
	sha, n, _ := e.app.Blobs.Put([]string{"ek.example"})
	e.app.Store.SetCategoryList(ctx, sys, ek.ID, sha, n)
	if out := sim(); out["action"] != "allow" {
		t.Errorf("kayıp liste eşleşmemeli: %v", out)
	}
	if d, name, err := e.app.API.Effective(ctx, mustAddr("127.0.0.1"), nil); err != nil || name != "Personel" || d.RuleID == 0 {
		t.Errorf("heartbeat politika hesabı: %v %q %v", d, name, err)
	}
	if !strings.Contains(e.metrics(), "adfilter_category_lists_missing 1") {
		t.Error("adfilter_category_lists_missing 1 olmalı")
	}
	if !strings.Contains(e.logs.String(), "kategori listesi açılamadı") {
		t.Error("uyarı loglanmalı")
	}
}

// Yalnızca beyaz liste: REST'te alan saklanır; simülasyon ve engelleme sayfası
// "beyaz listede yok" nedenini gösterir.
func TestAllowlistOnlyPolicy(t *testing.T) {
	e := startBlockPageApp(t)
	var pols []store.Policy
	e.do("GET", "/api/v1/policies", nil).json(t, &pols)
	pol := pols[1] // Personel (127.0.0.1 IP kuralı)
	r := e.do("PUT", fmt.Sprintf("/api/v1/policies/%d", pol.ID), map[string]any{"name": pol.Name,
		"block_response": "block_page", "allowlist_only": true})
	if r.code != 200 {
		t.Fatalf("güncelleme: %d %s", r.code, r.body)
	}
	entry := func(kind, d, scope string, ids ...uint32) uint32 {
		t.Helper()
		var le store.ListEntry
		r := e.do("POST", "/api/v1/lists", map[string]any{"kind": kind, "domain": d, "scope": scope, "policy_ids": ids})
		r.json(t, &le)
		if r.code != 201 {
			t.Fatalf("liste girdisi %s: %d %s", d, r.code, r.body)
		}
		return le.ID
	}
	izinli := entry("allow", "izinli.example", "policies", pol.ID)
	entry("allow", "genel.example", "all_except_allowlist_only")
	entry("allow", "herkes.example", "all")
	entry("allow", "site.example", "all")
	dar := entry("block", "site.example", "policies", pol.ID)
	var got store.Policy
	e.do("GET", fmt.Sprintf("/api/v1/policies/%d", pol.ID), nil).json(t, &got)
	if !got.AllowlistOnly {
		t.Fatalf("allowlist_only saklanmadı: %+v", got)
	}
	sim := func(d string) map[string]any {
		t.Helper()
		var out map[string]any
		e.do("POST", "/api/v1/simulate", map[string]string{"ip": "127.0.0.1", "domain": d}).json(t, &out)
		return out
	}
	eventually(t, "simülasyon", func() bool { return sim("baska.example")["match_kind"] == "not_allowlisted" })
	out := sim("baska.example")
	if out["action"] != "block" || out["category"] != "not-allowlisted" || !strings.Contains(out["explanation"].(string), "beyaz listede yok") {
		t.Errorf("simülasyon: %v", out)
	}
	eventually(t, "liste girdileri", func() bool { return sim("site.example")["match_kind"] == "blacklist" })
	out = sim("www.izinli.example")
	if le, _ := out["list_entry"].(map[string]any); out["action"] != "allow" || out["match_kind"] != "whitelist" ||
		le["id"] != float64(izinli) || le["scope"] != "Personel" ||
		!strings.Contains(out["explanation"].(string), fmt.Sprintf("merkezi beyaz liste #%d (Personel)", izinli)) {
		t.Errorf("beyaz liste: %v", out)
	}
	// "Tümü" kapsamı yalnızca beyaz liste politikalarını da açar; "hariç" kapsamı açmaz.
	if out := sim("genel.example"); out["match_kind"] != "not_allowlisted" {
		t.Errorf("yalnızca beyaz liste hariç kapsamı: %v", out)
	}
	if out := sim("herkes.example"); out["action"] != "allow" || out["list_entry"].(map[string]any)["scope"] != "tüm politikalar" {
		t.Errorf("tüm politikalar kapsamı: %v", out)
	}
	// Çakışmada dar kapsamlı (politikaya özel) kara girdi geniş beyaz girdiyi ezer.
	if out := sim("site.example"); out["action"] != "block" || out["list_entry"].(map[string]any)["id"] != float64(dar) {
		t.Errorf("dar kapsam kazanmalı: %v", out)
	}
	if res, body := e.raw("https", "baska.example", "baska.example", "GET", "/", nil); res.StatusCode != 403 ||
		!strings.Contains(body, "Beyaz listede yok") {
		t.Errorf("engelleme sayfası: %d %s", res.StatusCode, body)
	}
}

// Koşullu yönlendirme: REST ile kaydedilir, simülasyon "Koşullu yönlendirme"
// der ve değişiklik ayrı bir olay olarak loglanır; sistem kaydı salt okunurdur.
func TestForwarderSettingsAPI(t *testing.T) {
	e := startBlockPageApp(t)
	var cur map[string]any
	r := e.do("GET", "/api/v1/settings", nil)
	r.json(t, &cur)
	if sys, _ := cur["system_forwarders"].([]any); len(sys) != 1 || sys[0] != "10.in-addr.arpa" {
		t.Fatalf("sistem kayıtları: %v", cur["system_forwarders"])
	}
	delete(cur, "version")
	delete(cur, "updated_at")
	delete(cur, "system_forwarders")
	cur["forwarders"] = []map[string]any{{"domain": "bet.example", "servers": []string{"10.50.0.10"}}}
	cur["upstreams"] = []string{"9.9.9.9"}
	if r := e.do("PUT", "/api/v1/settings", cur, "If-Match", r.header.Get("ETag")); r.code != 200 {
		t.Fatalf("kaydet: %d %s", r.code, r.body)
	}
	if !strings.Contains(e.logs.String(), "event=dns_forwarding_changed") || !strings.Contains(e.logs.String(), `forwarders="bet.example=10.50.0.10:53"`) {
		t.Errorf("olay logu yok:\n%s", e.logs.String())
	}
	var out map[string]any
	eventually(t, "simülasyon", func() bool {
		e.do("POST", "/api/v1/simulate", map[string]string{"ip": "127.0.0.1", "domain": "www.bet.example"}).json(t, &out)
		return out["match_kind"] == "forwarded"
	})
	if out["action"] != "allow" || !strings.Contains(out["explanation"].(string), "Koşullu yönlendirme: bet.example → 10.50.0.10:53") {
		t.Errorf("simülasyon: %v", out)
	}
	cur["forwarders"] = []map[string]any{{"domain": "5.10.in-addr.arpa", "servers": []string{"10.0.0.1"}}}
	if r := e.do("PUT", "/api/v1/settings", cur); r.code != 400 || !strings.Contains(r.errMsg(), "sistem kaydı") {
		t.Errorf("sistem kaydının kapsamı reddedilmeli: %d %s", r.code, r.body)
	}
}

// Merkezi liste REST'i: değişiklikler Graylog olayı (list_entry_changed)
// olarak loglanır; süresi dolan girdi düşer ve "expire" olayı yazılır.
func TestListEntriesAPI(t *testing.T) {
	e := startBlockPageApp(t)
	var pols []store.Policy
	e.do("GET", "/api/v1/policies", nil).json(t, &pols)
	pol := pols[1] // Personel (127.0.0.1 IP kuralı)

	var le store.ListEntry
	r := e.do("POST", "/api/v1/lists", map[string]any{"kind": "allow", "domain": "bet.example", "scope": "policies",
		"policy_ids": []uint32{pol.ID}, "note": "pilot talebi"})
	r.json(t, &le)
	if r.code != 201 || le.ScopeText != "Personel" || le.CreatedBy != "ahmet" || le.Note != "pilot talebi" {
		t.Fatalf("oluşturma: %d %s", r.code, r.body)
	}
	if !strings.Contains(e.logs.String(), "event=list_entry_changed action=create actor=ahmet entry_id="+fmt.Sprint(le.ID)) ||
		!strings.Contains(e.logs.String(), "domain=bet.example scope=Personel") {
		t.Errorf("olay logu yok:\n%s", e.logs.String())
	}
	if r := e.do("POST", "/api/v1/lists", map[string]any{"kind": "allow", "domain": "bet.example", "scope": "policies",
		"policy_ids": []uint32{pol.ID}}); r.code != 409 {
		t.Errorf("tekrar 409 olmalı: %d %s", r.code, r.body)
	}
	sim := func(d string) map[string]any {
		var out map[string]any
		e.do("POST", "/api/v1/simulate", map[string]string{"ip": "127.0.0.1", "domain": d}).json(t, &out)
		return out
	}
	eventually(t, "beyaz liste kategoriyi ezer", func() bool { return sim("bet.example")["action"] == "allow" })

	// Politika özeti salt okunurdur.
	var got store.Policy
	e.do("GET", fmt.Sprintf("/api/v1/policies/%d", pol.ID), nil).json(t, &got)
	if !slices.Equal(got.Whitelist, []string{"bet.example"}) {
		t.Errorf("politika özeti: %+v", got)
	}

	// Kısa süreli güncelleme; eski sürüm 409.
	exp := time.Now().Add(1500 * time.Millisecond).UTC()
	in := map[string]any{"kind": "allow", "domain": "bet.example", "scope": "policies", "policy_ids": []uint32{pol.ID}, "expires_at": exp}
	if r := e.do("PUT", fmt.Sprintf("/api/v1/lists/%d", le.ID), in, "If-Match", `"99"`); r.code != 409 {
		t.Errorf("eski sürüm 409: %d", r.code)
	}
	if r := e.do("PUT", fmt.Sprintf("/api/v1/lists/%d", le.ID), in, "If-Match", fmt.Sprintf(`"%d"`, le.Version)); r.code != 200 {
		t.Fatalf("güncelleme: %d %s", r.code, r.body)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.app.expireLists(ctx, 100*time.Millisecond)
	eventually(t, "süre dolumu", func() bool { return strings.Contains(e.logs.String(), "action=expire actor=system") })
	eventually(t, "süresi dolan girdi düşer", func() bool { return sim("bet.example")["action"] == "block" })
	e.do("GET", fmt.Sprintf("/api/v1/lists/%d", le.ID), nil).json(t, &le)
	if !le.Expired {
		t.Errorf("girdi süresi dolmuş görünmeli: %+v", le)
	}
	if r := e.do("DELETE", fmt.Sprintf("/api/v1/lists/%d", le.ID), nil); r.code != 204 || !strings.Contains(e.logs.String(), "action=delete") {
		t.Errorf("silme: %d", r.code)
	}
}

// RADIUS kullanıcı adı (kimlik numarası olabilir) engelleme sayfasında ve
// erişim talebi bağlantısında maskelenir.
func TestBlockPageMasksRadiusUser(t *testing.T) {
	e := startBlockPageApp(t)
	ctx := context.Background()
	st := e.app.Store
	doc, _ := st.GetSettings(ctx)
	set := doc.Settings
	set.BlockPageContact = "bt@example.com"
	if _, err := st.UpdateSettings(ctx, store.Actor{Name: "test"}, set, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSession(ctx, store.Actor{Name: "test"}, mustAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertRadiusSession(ctx, store.Actor{Name: "radius:hotspot"},
		store.RadiusSession{IP: mustAddr("127.0.0.1"), Username: "12345678901", DisplayName: "Ayşe Yılmaz"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"https", "http"} {
		res, body := e.raw(scheme, "bet.example", "bet.example", "GET", "/", nil)
		if res.StatusCode != 403 || strings.Contains(body, "12345678901") || !strings.Contains(body, "*******8901") ||
			!strings.Contains(body, "mailto:") {
			t.Errorf("%s: RADIUS kullanıcı adı maskeli olmalı: %d\n%s", scheme, res.StatusCode, body)
		}
	}
}
