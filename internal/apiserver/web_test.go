package apiserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/spnego"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testad"
	"github.com/a1is3n/adfilter/internal/webauth"
)

// browser çerezli bir web istemcisidir (tarayıcının karşılığı).
type browser struct {
	e    *env
	c    *http.Client
	csrf string
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	pem, _ := os.ReadFile(e.app.CertFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c := &http.Client{Jar: jar, Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	e.t.Cleanup(c.CloseIdleConnections)
	return &browser{e: e, c: c}
}

func (b *browser) url(path string) string { return "https://" + b.e.app.APIAddr.String() + path }

// do isteği gönderir; durum değiştiren isteklere CSRF token'ını ekler.
// headers çiftler hâlinde başlık; değer "" ise başlık silinir.
func (b *browser) do(method, path string, body any, headers ...string) resp {
	b.e.t.Helper()
	var rd io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, b.url(path), rd)
	req.Header.Set("Content-Type", "application/json")
	if method != "GET" && b.csrf != "" {
		req.Header.Set(webauth.CSRFHeader, b.csrf)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			req.Header.Del(headers[i])
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, out}
}

func (b *browser) login(user, password string) (resp, webauth.Me) {
	b.e.t.Helper()
	r := b.do("POST", "/api/auth/login", map[string]string{"username": user, "password": password})
	var me webauth.Me
	if r.code == 200 {
		r.json(b.e.t, &me)
		b.csrf = me.CSRFToken
	}
	return r, me
}

// sso SPNEGO ile giriş yapar (Intranet bölgesindeki tarayıcının karşılığı).
func (b *browser) sso(cl *client.Client, spn string) (int, webauth.Me) {
	b.e.t.Helper()
	req, _ := http.NewRequest("GET", b.url("/api/auth/sso"), nil)
	res, err := spnego.NewClient(cl, b.c, spn).Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	var me webauth.Me
	if res.StatusCode == 200 {
		json.NewDecoder(res.Body).Decode(&me)
		b.csrf = me.CSRFToken
	}
	return res.StatusCode, me
}

// startSambaWeb rol gruplarının yapılandırmadaki adlardan SID'lere çözüldüğünü bekler.
func startSambaWeb(t *testing.T, ad *testad.AD, mod func(*Config)) *env {
	t.Helper()
	e := startAppWith(t, func(c *Config) {
		c.Kerberos = KerberosConfig{Realm: ad.Realm, KeytabFile: ad.Keytab, SPN: ad.SPN(), ServiceAccount: "svc_adfilter"}
		c.LDAP = LDAPConfig{URL: "ldaps://" + ad.DCFQDN, CAFile: ad.CAFile}
		if mod != nil {
			mod(c)
		}
		if err := c.checkKerberos(); err != nil {
			t.Fatal(err)
		}
	})
	eventually(t, "rol grupları çözüldü", func() bool {
		v := e.app.Roles.View()
		return len(v.Roles.Admins) > 0 && v.Roles.Admins[0].Name != ""
	})
	return e
}

// adminLDAP test DC'sine Administrator olarak bağlanır (grup üyeliğini değiştirmek için).
func adminLDAP(t *testing.T, ad *testad.AD) *ldap.Conn {
	t.Helper()
	pem, _ := os.ReadFile(ad.CAFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c, err := ldap.DialURL("ldaps://"+ad.DCFQDN, ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: ad.DCFQDN}))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bind("CN=Administrator,CN=Users,"+ad.BaseDN, ad.Password); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// setMember kullanıcıyı (DN'i ile) gruba ekler veya gruptan çıkarır.
func setMember(t *testing.T, c *ldap.Conn, ad *testad.AD, group, userDN string, add bool) {
	t.Helper()
	m := ldap.NewModifyRequest("CN="+group+",CN=Users,"+ad.BaseDN, nil)
	member := []string{userDN}
	if add {
		m.Add("member", member)
	} else {
		m.Delete("member", member)
	}
	// Zaten üye / zaten üye değil hataları yok sayılır (Samba "zaten üye"
	// için 68 Entry Already Exists döner).
	if err := c.Modify(m); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) &&
		!ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) &&
		!ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) && !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatal(err)
	}
}

// Form girişi Samba varsayılanlarıyla (strong auth, kilitleme eşiği 0) ve
// rollere göre yetkiler.
func TestWebLoginSamba(t *testing.T) {
	ad := testad.Get(t)
	e := startSambaWeb(t, ad, nil)

	rv := e.app.Roles.View().Roles
	if len(rv.Admins) != 1 || rv.Admins[0].SID != ad.SID["dnsfilter-admins"] ||
		rv.LogViewers[0].SID != ad.SID["dnsfilter-logviewers"] || rv.Viewers[0].Name != "DNSFilter-Viewers" {
		t.Fatalf("varsayılan rol grupları: %+v", rv)
	}

	cases := []struct {
		user  string
		perms []string
		// beklenen durum kodları: kurallar (view), kural oluşturma (manage), ayarlar (manage), loglar (logs)
		rules, create, settings, logs int
	}{
		// yonetici: Admins'e BT-Yonetim üzerinden iç içe üye + LogViewers
		{"yonetici", []string{"logs", "manage"}, 200, 201, 200, 503},
		{"izleyici", []string{"view"}, 200, 403, 403, 403},
		{"denetci", []string{"logs"}, 403, 403, 403, 503},
	}
	for _, c := range cases {
		b := e.browser()
		r, me := b.login(strings.ToUpper(c.user)+"@"+strings.ToLower(ad.Realm), ad.Password)
		if r.code != 200 || me.Username != c.user || !slices.Equal(me.Permissions, c.perms) || me.Method != "form" ||
			me.CSRFToken == "" || me.IdleTimeout != 1800 {
			t.Fatalf("%s girişi: %d %s %+v", c.user, r.code, r.body, me)
		}
		cookie := r.header.Get("Set-Cookie")
		for _, want := range []string{webauth.CookieName + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
			if !strings.Contains(cookie, want) {
				t.Errorf("%s çerezi %q içermeli: %s", c.user, want, cookie)
			}
		}
		got := []int{
			b.do("GET", "/api/v1/rules", nil).code,
			b.do("POST", "/api/v1/rules", map[string]any{"type": "ip", "selector": "10.9.9." + map[string]string{"yonetici": "1", "izleyici": "2", "denetci": "3"}[c.user], "policy_id": 1}).code,
			b.do("GET", "/api/v1/settings", nil).code,
			b.do("GET", "/api/v1/logs", nil).code, // ClickHouse yok: yetki varsa 503
		}
		if want := []int{c.rules, c.create, c.settings, c.logs}; !slices.Equal(got, want) {
			t.Errorf("%s: %v, beklenen %v", c.user, got, want)
		}
	}

	// CSRF: çerezli durum değiştiren istek token'sız veya çapraz siteden reddedilir.
	b := e.browser()
	b.login("yonetici", ad.Password)
	if r := b.do("POST", "/api/v1/rules", map[string]any{"type": "ip", "selector": "10.9.8.1", "policy_id": 1},
		webauth.CSRFHeader, ""); r.code != 403 {
		t.Errorf("CSRF token'sız: %d", r.code)
	}
	if r := b.do("POST", "/api/v1/rules", map[string]any{"type": "ip", "selector": "10.9.8.2", "policy_id": 1},
		"Sec-Fetch-Site", "cross-site"); r.code != 403 {
		t.Errorf("çapraz site: %d", r.code)
	}
	var rules []store.Rule
	b.do("GET", "/api/v1/rules", nil).json(t, &rules)
	r := rules[len(rules)-1]
	if r.Selector != "10.9.9.1" {
		t.Errorf("yalnızca yonetici'nin kuralı oluşmalı: %+v", rules)
	}
	// Audit'te kullanıcı adı aktör olarak görünür.
	a := lastAudit(t, e)
	if a.Actor != "yonetici" && a.Action != "login" {
		t.Errorf("audit: %+v", a)
	}

	// Çıkış oturumu sonlandırır.
	if r := b.do("POST", "/api/auth/logout", nil); r.code != 204 {
		t.Errorf("çıkış: %d", r.code)
	}
	if r := b.do("GET", "/api/auth/me", nil); r.code != 401 {
		t.Errorf("çıkıştan sonra: %d", r.code)
	}

	// Reddedilenler.
	for _, c := range []struct {
		user, pw string
		code     int
	}{
		{"ahmet", ad.Password, 403},        // rol grubunda değil
		{"yonetici", "yanlis-parola", 401}, // yanlış parola
		{"yok-boyle-biri", "x", 401},       // dizinde yok: aynı cevap
		{"yonetici", "", 400},              // boş parola: kimliksiz bind olmasın
		{"PC01$", ad.Password, 403},        // makine hesabı
	} {
		if r, _ := e.browser().login(c.user, c.pw); r.code != c.code {
			t.Errorf("%s/%q: %d %s", c.user, c.pw, r.code, r.body)
		}
	}
	if r := e.browser().do("POST", "/api/auth/login", map[string]string{"username": "yonetici", "password": ad.Password},
		"Sec-Fetch-Site", "cross-site"); r.code != 403 {
		t.Errorf("çapraz site giriş: %d", r.code)
	}
	if !strings.Contains(e.metrics(), `adfilter_web_logins_total{method="form",result="ok"}`) {
		t.Error("giriş metriği yok")
	}
}

// Kerberos SSO: Intranet bölgesindeki tarayıcı Windows oturumunun biletini gönderir.
func TestWebSSOSamba(t *testing.T) {
	ad := testad.Get(t)
	e := startSambaWeb(t, ad, nil)
	b := e.browser()
	// Bilet yoksa 401 + Negotiate: arayüz forma düşer.
	if r := b.do("GET", "/api/auth/sso", nil); r.code != 401 || r.header.Get("WWW-Authenticate") != "Negotiate" {
		t.Fatalf("biletsiz SSO: %d %v", r.code, r.header)
	}
	code, me := b.sso(ad.Login(t, "izleyici"), ad.SPN())
	if code != 200 || me.Username != "izleyici" || me.Method != "sso" || !slices.Equal(me.Permissions, []string{"view"}) {
		t.Fatalf("SSO: %d %+v", code, me)
	}
	if r := b.do("GET", "/api/v1/status", nil); r.code != 200 {
		t.Errorf("SSO oturumu: %d", r.code)
	}
	if r := b.do("GET", "/api/v1/sessions", nil); r.code != 403 {
		t.Errorf("izleyici oturum listesini görmemeli: %d", r.code)
	}
	if code, _ := e.browser().sso(ad.Login(t, "ahmet"), ad.SPN()); code != 403 {
		t.Errorf("rol grubu olmayan SSO: %d", code)
	}
	if code, _ := e.browser().sso(ad.Login(t, "PC01$"), ad.SPN()); code != 403 {
		t.Errorf("makine hesabı SSO: %d", code)
	}
}

// Kaba kuvvet denemeleri AD hesabını kilitlememeli: kilit kullanıcısına
// eşiği 3 olan bir PSO uygulanmış (servis hesabı PSO'yu okuyamaz; eşik 3
// varsayılır). İki hatalı denemeden sonra API bind yapmayı bırakır.
func TestWebLoginLockoutGuard(t *testing.T) {
	ad := testad.Get(t)
	e := startSambaWeb(t, ad, nil)
	ctx := context.Background()
	dir := e.app.Directory
	li, err := dir.LoginInfo(ctx, "kilit")
	if err != nil {
		t.Fatal(err)
	}
	if li.Policy.Known || !strings.Contains(li.Policy.Source, "kilit-pso") || li.Locked {
		t.Fatalf("PSO: %+v", li)
	}
	// Önceki çalışmalardan kalan sayaç doğru parolayla sıfırlanır.
	if err := dir.Bind(ctx, li.DN, ad.Password); err != nil {
		t.Fatal(err)
	}
	b := e.browser()
	for i := range 2 {
		if r, _ := b.login("kilit", "yanlis"); r.code != 401 {
			t.Fatalf("hatalı deneme %d: %d", i+1, r.code)
		}
	}
	for _, pw := range []string{"yanlis", ad.Password} {
		if r, _ := b.login("kilit", pw); r.code != 429 {
			t.Errorf("üçüncü deneme (%q) bind yapılmadan reddedilmeli: %d %s", pw, r.code, r.body)
		}
	}
	li, _ = dir.LoginInfo(ctx, "kilit")
	if li.Locked || li.BadPwdCount != 2 {
		t.Errorf("hesap kilitlenmemeli: %+v", li)
	}
	dir.Bind(ctx, li.DN, ad.Password) // sayaç sıfırlanır
	a := lastAudit(t, e)
	if a.Action != "login_blocked" || a.Actor != "kilit" {
		t.Errorf("audit: %+v", a)
	}
}

// Rol grubundan çıkarılan kullanıcının oturumu grup denetiminde düşer.
func TestWebSessionRecheck(t *testing.T) {
	ad := testad.Get(t)
	e := startSambaWeb(t, ad, func(c *Config) { c.LDAP.GroupCacheTTL = 500 * time.Millisecond })
	admin := adminLDAP(t, ad)
	li, err := e.app.Directory.LoginInfo(context.Background(), "gecici")
	if err != nil {
		t.Fatal(err)
	}
	gecici := li.DN // CN=Gecici Kullanici,...
	setMember(t, admin, ad, "DNSFilter-Admins", gecici, true)
	t.Cleanup(func() { setMember(t, admin, ad, "DNSFilter-Admins", gecici, true) })

	b := e.browser()
	if r, me := b.login("gecici", ad.Password); r.code != 200 || !slices.Equal(me.Permissions, []string{"manage"}) {
		t.Fatalf("giriş: %d %+v", r.code, me)
	}
	// Viewers'a eklenince yetkiler birleşir (manage view'ı zaten kapsar; logs ayrı).
	setMember(t, admin, ad, "DNSFilter-LogViewers", gecici, true)
	t.Cleanup(func() { setMember(t, admin, ad, "DNSFilter-LogViewers", gecici, false) })
	time.Sleep(600 * time.Millisecond)
	var me webauth.Me
	b.do("GET", "/api/auth/me", nil).json(t, &me)
	if !slices.Equal(me.Permissions, []string{"logs", "manage"}) {
		t.Errorf("birleşen yetkiler: %v", me.Permissions)
	}

	setMember(t, admin, ad, "DNSFilter-Admins", gecici, false)
	setMember(t, admin, ad, "DNSFilter-LogViewers", gecici, false)
	time.Sleep(600 * time.Millisecond)
	if r := b.do("GET", "/api/v1/rules", nil); r.code != 401 {
		t.Fatalf("gruptan çıkarılan kullanıcının oturumu düşmeli: %d", r.code)
	}
	a := lastAudit(t, e)
	if a.Actor != "gecici" || a.Action != "session_end" || !strings.Contains(string(a.After), "removed_from_role_groups") {
		t.Errorf("audit: %+v %s", a, a.After)
	}
}

// Rol eşlemesi yalnızca yapılandırmadan gelir (ad veya SID); ayarlardan
// değiştirilemez ve arayüzde salt okunur görünür. Yönetici token'ları
// kapatılabilir ve kapalıyken kullanım denemesi audit'e yazılır.
func TestWebRolesAndTokenSwitch(t *testing.T) {
	ad := testad.Get(t)
	e := startSambaWeb(t, ad, func(c *Config) {
		// Muhasebe adla, Teknik SID ile; Duyurular dağıtım grubu ve olmayan grup çözülemez.
		// Yalnızca bir rol verilirse diğerleri boş kalır (varsayılanlar üçü de boşsa uygulanır).
		c.Web.Roles = WebRoles{Admins: []string{"DNSFilter-Admins"}, LogViewers: []string{"DNSFilter-LogViewers"},
			Viewers: []string{"DNSFilter-Viewers", "Muhasebe", ad.SID["teknik"], "Duyurular", "YokBoyleGrup"}}
	})
	b := e.browser()
	b.login("yonetici", ad.Password)

	var v api.RolesView
	b.do("GET", "/api/v1/web/roles", nil).json(t, &v)
	names := map[string]string{}
	for _, g := range v.Roles.Viewers {
		names[g.SID] = g.Name
	}
	if len(v.Roles.Viewers) != 3 || names[ad.SID["muhasebe"]] != "Muhasebe" || names[ad.SID["teknik"]] != "Teknik" ||
		!slices.Equal(v.Unresolved, []string{"Duyurular", "YokBoyleGrup"}) || !strings.Contains(v.Source, "web.roles") {
		t.Fatalf("roller: %+v", v)
	}
	// ahmet (Muhasebe) ve veli (Yazilim -> Teknik, iç içe) izleyici.
	for _, u := range []string{"ahmet", "veli"} {
		if r, me := e.browser().login(u, ad.Password); r.code != 200 || !slices.Equal(me.Permissions, []string{"view"}) {
			t.Errorf("%s izleyici olmalı: %d %+v", u, r.code, me)
		}
	}
	// İzleyici rol eşlemesini göremez; ayarlarla değiştirme denemesi reddedilir.
	iz := e.browser()
	iz.login("izleyici", ad.Password)
	if r := iz.do("GET", "/api/v1/web/roles", nil); r.code != 403 {
		t.Errorf("izleyici: %d", r.code)
	}
	var st store.SettingsDoc
	r := b.do("GET", "/api/v1/settings", nil)
	r.json(t, &st)
	if strings.Contains(string(r.body), "web_roles") {
		t.Errorf("ayarlarda rol eşlemesi olmamalı: %s", r.body)
	}
	var raw map[string]any
	json.Unmarshal(r.body, &raw)
	delete(raw, "version")
	delete(raw, "updated_at")
	raw["web_roles"] = map[string]any{"admins": []map[string]string{{"sid": ad.SID["muhasebe"], "name": "Muhasebe"}}}
	if r := b.do("PUT", "/api/v1/settings", raw); r.code != 400 {
		t.Errorf("ayarlarla rol değiştirme reddedilmeli: %d %s", r.code, r.body)
	}

	in := st.Settings
	off := false
	in.AdminTokensEnabled = &off
	if r := b.do("PUT", "/api/v1/settings", in); r.code != 200 {
		t.Fatalf("ayar: %d %s", r.code, r.body)
	}
	if r := e.do("GET", "/api/v1/rules", nil); r.code != 401 || !strings.Contains(r.errMsg(), "kapatılmış") {
		t.Errorf("kapalı token: %d %s", r.code, r.body)
	}
	var audit []store.AuditEntry
	b.do("GET", "/api/v1/audit?limit=5", nil).json(t, &audit)
	if a := audit[0]; a.Action != "token_rejected" || a.Actor != "ahmet" {
		t.Errorf("audit: %+v", audit)
	}
	on := true
	in.AdminTokensEnabled = &on
	if r := b.do("PUT", "/api/v1/settings", in); r.code != 200 {
		t.Fatalf("ayar: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/rules", nil); r.code != 200 {
		t.Errorf("açılan token: %d", r.code)
	}
}
