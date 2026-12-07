package apiserver

import (
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/spnego"

	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testad"
)

// startSamba Kerberos ve LDAP'ı test DC'sine yönlendirilmiş bir API başlatır.
func startSamba(t *testing.T, ad *testad.AD) *env {
	t.Helper()
	return startAppWith(t, func(c *Config) {
		c.Kerberos = KerberosConfig{Realm: ad.Realm, KeytabFile: ad.Keytab, SPN: ad.SPN(), ServiceAccount: "svc_adfilter"}
		c.LDAP = LDAPConfig{URL: "ldaps://" + ad.DCFQDN, CAFile: ad.CAFile}
		c.Heartbeat.TouchInterval = 100 * time.Millisecond
		if err := c.checkKerberos(); err != nil {
			t.Fatal(err)
		}
	})
}

// call, cl'nin Kerberos kimliğiyle spn için bilet alıp isteği gönderir
// (curl.exe --negotiate'in karşılığı).
func (e *env) call(cl *client.Client, spn, method, path string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, "https://"+e.app.APIAddr.String()+path, nil)
	res, err := spnego.NewClient(cl, e.http, spn).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(b))
}

func (e *env) metrics() string {
	e.t.Helper()
	req, _ := http.NewRequest("GET", "https://"+e.app.NodeAddr.String()+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+metricsToken)
	res, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		e.t.Fatalf("/metrics: %s", res.Status)
	}
	return string(b)
}

func TestHeartbeatSamba(t *testing.T) {
	ad := testad.Get(t)
	e := startSamba(t, ad)
	ahmet, veli, pc := ad.Login(t, "ahmet"), ad.Login(t, "veli"), ad.Login(t, "PC01$")
	spn := ad.SPN()
	localhost := netip.MustParseAddr("127.0.0.1")

	// Muhasebe grubuna (SID ile) ayrı politika.
	var pol store.Policy
	e.do("POST", "/api/v1/policies", map[string]any{"name": "Muhasebe Politikası"}).json(t, &pol)
	if r := e.do("POST", "/api/v1/lists", map[string]any{"kind": "block", "domain": "oyun.example", "scope": "policies",
		"policy_ids": []uint32{pol.ID}}); r.code != 201 {
		t.Fatalf("liste girdisi: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/rules", map[string]any{"type": "group", "selector": "Muhasebe",
		"sid": ad.SID["muhasebe"], "policy_id": pol.ID}); r.code != 201 {
		t.Fatalf("kural: %d %s", r.code, r.body)
	}
	n := e.startNode(e.newToken("dns1"), t.TempDir(), false)

	code, body := e.call(ahmet, spn, "GET", "/api/heartbeat")
	if code != 200 || body != "ok ahmet 127.0.0.1 Muhasebe Politikası" {
		t.Fatalf("ahmet heartbeat: %d %q", code, body)
	}
	var sessions []store.Session
	e.do("GET", "/api/v1/sessions", nil, bearer(fullToken)...).json(t, &sessions)
	if len(sessions) != 1 || sessions[0].Username != "ahmet" || sessions[0].UserSID != ad.SID["ahmet"] ||
		!slices.Contains(sessions[0].Groups, policy.Group{SID: ad.SID["muhasebe"], Name: "Muhasebe"}) ||
		slices.ContainsFunc(sessions[0].Groups, func(g policy.Group) bool { return g.SID == ad.SID["duyurular"] }) {
		t.Fatalf("oturum: %+v", sessions)
	}
	if du, err := e.app.Store.GetDirectoryUser(t.Context(), "ahmet"); err != nil || du.UserSID != ad.SID["ahmet"] {
		t.Fatalf("son bilinen kimlik kaydedilmedi: %+v %v", du, err)
	}

	// DNS düğümü oturumu alır ve grup kuralını uygular.
	eventually(t, "düğümde ahmet oturumu", func() bool {
		s := n.store.Load()
		return s != nil && s.Session(localhost) != nil && s.Session(localhost).Username == "ahmet"
	})
	if res := n.decide("127.0.0.1", "oyun.example"); !res.Blocked() || res.Decision.PolicyID != pol.ID || res.Decision.Group != "Muhasebe" {
		t.Fatalf("düğüm kararı: %+v", res)
	}

	// İkinci heartbeat: oturum değişmediği için sürüm artmaz, last_seen
	// toplu yayınla düğüme ulaşır.
	v := e.version()
	before := n.store.Load().Session(localhost).LastSeen
	time.Sleep(10 * time.Millisecond)
	if code, _ := e.call(ahmet, spn, "POST", "/api/heartbeat"); code != 200 {
		t.Fatalf("ikinci heartbeat: %d", code)
	}
	eventually(t, "düğümde last_seen tazelendi", func() bool {
		return n.store.Load().Session(localhost).LastSeen.After(before)
	})
	if e.version() != v {
		t.Error("değişmeyen oturum sürümü artırmamalı")
	}

	// İç içe grup: veli -> Yazilim -> Teknik; aynı IP'deki oturumu ezer.
	code, body = e.call(veli, spn, "GET", "/api/heartbeat")
	if code != 200 || body != "ok veli 127.0.0.1 Varsayılan" {
		t.Fatalf("veli heartbeat: %d %q", code, body)
	}
	eventually(t, "düğümde veli oturumu", func() bool {
		s := n.store.Load().Session(localhost)
		return s != nil && s.Username == "veli" && slices.ContainsFunc(s.Groups, func(g policy.Group) bool { return g.Name == "Teknik" })
	})

	// Makine hesabı reddedilir.
	if code, body := e.call(pc, spn, "GET", "/api/heartbeat"); code != 403 || !strings.Contains(body, "makine") {
		t.Fatalf("makine hesabı: %d %q", code, body)
	}

	// Logoff: yalnızca oturumun sahibi kapatabilir.
	if code, _ := e.call(ahmet, spn, "POST", "/api/logoff"); code != 403 {
		t.Fatalf("başkasının oturumu kapatılabildi: %d", code)
	}
	if code, body := e.call(veli, spn, "POST", "/api/logoff"); code != 200 || body != "ok logoff veli 127.0.0.1" {
		t.Fatalf("logoff: %d %q", code, body)
	}
	if code, _ := e.call(veli, spn, "POST", "/api/logoff"); code != 404 {
		t.Fatalf("ikinci logoff: %d", code)
	}
	eventually(t, "düğümde oturum silindi", func() bool { return n.store.Load().Session(localhost) == nil })

	// Başka bir servis için alınmış bilet (DC'nin anahtarıyla şifreli) çözülemez.
	if code, _ := e.call(ahmet, "ldap/"+ad.DCFQDN, "GET", "/api/heartbeat"); code != 401 {
		t.Fatalf("yanlış SPN: %d", code)
	}
	if !strings.Contains(e.logs.String(), "Kerberos doğrulaması başarısız") {
		t.Error("başarısız doğrulama loglanmadı")
	}

	m := e.metrics()
	for _, want := range []string{
		`adfilter_directory_up 1`,
		`adfilter_heartbeat_auth_failures_total{reason="decrypt"} 1`,
		`adfilter_heartbeat_requests_total{endpoint="heartbeat",result="machine"} 1`,
		`adfilter_heartbeat_requests_total{endpoint="logoff",result="forbidden"} 1`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrik eksik: %s", want)
		}
	}
}

func TestHeartbeatSambaSharedHost(t *testing.T) {
	ad := testad.Get(t)
	e := startSamba(t, ad)
	r := e.do("GET", "/api/v1/settings", nil)
	var st store.SettingsDoc
	r.json(t, &st)
	st.Settings.SharedHosts = []string{"127.0.0.0/8"}
	if r := e.do("PUT", "/api/v1/settings", st.Settings, "If-Match", r.header.Get("ETag")); r.code != 200 {
		t.Fatalf("ayarlar: %d %s", r.code, r.body)
	}
	code, body := e.call(ad.Login(t, "ahmet"), ad.SPN(), "GET", "/api/heartbeat")
	if code != 200 || !strings.Contains(body, "çok kullanıcılı") {
		t.Fatalf("çok kullanıcılı IP: %d %q", code, body)
	}
	var sessions []store.Session
	e.do("GET", "/api/v1/sessions", nil, bearer(fullToken)...).json(t, &sessions)
	if len(sessions) != 0 {
		t.Fatalf("çok kullanıcılı IP'de oturum açılmamalı: %+v", sessions)
	}
}

// LDAP'a ulaşılamazken (yanlış port) heartbeat, PostgreSQL'deki son bilinen
// gruplarla sürer.
func TestHeartbeatSambaLDAPDown(t *testing.T) {
	ad := testad.Get(t)
	e := startSamba(t, ad)
	ahmet := ad.Login(t, "ahmet")
	if code, _ := e.call(ahmet, ad.SPN(), "GET", "/api/heartbeat"); code != 200 {
		t.Fatal(code)
	}
	e.app.Close() // API yeniden başlıyor: bellekteki cache kaybolur

	// Aynı veritabanıyla, DC'nin LDAPS portuna ulaşamayan yeni bir API.
	e2 := startAppWith(t, func(c *Config) {
		*c = *e.cfg
		c.LDAP.URL = "ldaps://" + ad.DCFQDN + ":1"
	})
	code, body := e2.call(ahmet, ad.SPN(), "GET", "/api/heartbeat")
	if code != 200 || !strings.HasPrefix(body, "ok ahmet 127.0.0.1") {
		t.Fatalf("LDAP kapalıyken heartbeat: %d %q", code, body)
	}
	var sessions []store.Session
	e2.do("GET", "/api/v1/sessions", nil, bearer(fullToken)...).json(t, &sessions)
	if len(sessions) != 1 || !slices.Contains(sessions[0].Groups, policy.Group{SID: ad.SID["muhasebe"], Name: "Muhasebe"}) {
		t.Fatalf("son bilinen gruplar kullanılmadı: %+v", sessions)
	}
	m := e2.metrics()
	if !strings.Contains(m, "adfilter_directory_up 0") || !strings.Contains(m, "adfilter_directory_stale_users 1") {
		t.Errorf("metrikler:\n%s", grep(m, "adfilter_directory"))
	}
	if !strings.Contains(e2.logs.String(), "son bilinen gruplarla") {
		t.Error("eski gruplar loglanmadı")
	}
}

func grep(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
