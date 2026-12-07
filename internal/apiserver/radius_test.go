package apiserver

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

const (
	radiusTok  = "test-radius-token-0123456789abcdef"
	radiusTok2 = "test-radius-token-uzak-0123456789ab"
)

func startRadius(t *testing.T) *env {
	t.Helper()
	return startAppWith(t, func(c *Config) {
		c.Radius = []api.RadiusToken{
			{Name: "hotspot", Token: radiusTok, Callers: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				Subnets: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}},
			{Name: "uzak", Token: radiusTok2, Callers: []netip.Prefix{netip.MustParsePrefix("10.0.0.30/32")},
				Subnets: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}},
		}
	})
}

type radiusErr struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func (r resp) code2(t *testing.T) string {
	t.Helper()
	var e radiusErr
	r.json(t, &e)
	if e.Message == "" {
		t.Errorf("hata gövdesinde message yok: %s", r.body)
	}
	return e.Error
}

func auditCount(t *testing.T, e *env, entity, action string) int {
	t.Helper()
	l, err := e.app.Store.ListAudit(context.Background(), 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range l {
		if a.Entity == entity && a.Action == action {
			n++
		}
	}
	return n
}

func TestRadiusSessionsREST(t *testing.T) {
	e := startRadius(t)
	auth := []string{"Authorization", "Bearer " + radiusTok}
	ctx := context.Background()

	one := map[string]any{"ip": "10.99.0.5", "username": "12345678901", "display_name": "Ayşe Yılmaz",
		"groups": []string{"radius:personel"}}
	r := e.do("POST", "/api/v1/sessions", one, auth...)
	var out struct{ IP, Status string }
	if r.json(t, &out); r.code != 200 || out.IP != "10.99.0.5" || out.Status != "ok" {
		t.Fatalf("tek kayıt: %d %s", r.code, r.body)
	}
	if r = e.do("POST", "/api/v1/sessions", one, auth...); r.code != 200 || !strings.Contains(string(r.body), `"unchanged"`) {
		t.Fatalf("tazeleme: %d %s", r.code, r.body)
	}
	if n := auditCount(t, e, store.EntitySession, "create"); n != 1 {
		t.Errorf("yalnızca yeni oturum audit'e girmeli: %d", n)
	}

	// Liste: kısmi başarı 200.
	e.app.Store.UpsertSession(ctx, policy.Session{IP: netip.MustParseAddr("10.99.0.9"), Username: "ahmet", LastSeen: time.Now()}, "heartbeat")
	r = e.do("POST", "/api/v1/sessions", map[string]any{"sessions": []map[string]any{
		{"ip": "10.99.0.6", "username": "y12345", "groups": []string{"radius:yuklenici"}},
		{"ip": "10.1.1.1", "username": "y1"},
		{"ip": "10.99.0.7", "username": "y2", "groups": []string{"Domain Users"}},
		{"ip": "10.99.0.9", "username": "y3"},
		{"ip": "yok", "username": "y4"},
		{"ip": "10.99.0.5", "username": "12345678901", "groups": []string{"radius:personel"}},
	}}, auth...)
	var list struct {
		Results []struct{ IP, Status, Error string }
	}
	r.json(t, &list)
	got := []string{}
	for _, x := range list.Results {
		got = append(got, x.IP+" "+x.Status+" "+x.Error)
	}
	want := []string{"10.99.0.6 ok ", "10.1.1.1 error ip_out_of_scope", "10.99.0.7 error invalid",
		"10.99.0.9 error session_owned_by_kerberos", "yok error invalid", "10.99.0.5 unchanged "}
	if r.code != 200 || strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("liste: %d\n got %v\nwant %v", r.code, got, want)
	}

	// Tek kayıt hataları: HTTP kodu ve {"error","message"}.
	for _, c := range []struct {
		body   map[string]any
		status int
		code   string
	}{
		{map[string]any{"ip": "10.99.1.1", "username": "x"}, 403, "ip_out_of_scope"},
		{map[string]any{"ip": "10.99.0.9", "username": "x"}, 409, "session_owned_by_kerberos"},
		{map[string]any{"ip": "10.99.0.8", "username": " "}, 400, "invalid"},
		{map[string]any{"ip": "10.99.0.8", "username": "x", "groups": []string{"radius:Büyük"}}, 400, "invalid"},
		{map[string]any{"ip": "10.99.0.8", "username": "@misafir"}, 400, "invalid"}, // NormalizeUser boşaltır
		{map[string]any{"ip": "10.99.0.8", "username": "HOTSPOT\\"}, 400, "invalid"},
		{map[string]any{"ip": "10.99.0.8", "username": "EXAMPLE\\ahmet"}, 400, "invalid"}, // AD adıyla çakışır
	} {
		if r := e.do("POST", "/api/v1/sessions", c.body, auth...); r.code != c.status || r.code2(t) != c.code {
			t.Errorf("%v: %d %s", c.body, r.code, r.body)
		}
	}
	big := make([]map[string]any, 1001)
	if r := e.do("POST", "/api/v1/sessions", map[string]any{"sessions": big}, auth...); r.code != 400 || r.code2(t) != "invalid" {
		t.Errorf("1001 oturum: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/sessions", "{bozuk", auth...); r.code != 400 {
		t.Errorf("bozuk JSON: %d", r.code)
	}

	// Kimlik ve kapsam.
	if r := e.do("POST", "/api/v1/sessions", one, "Authorization", "Bearer yanlis-token-0123456789abcdefgh"); r.code != 401 {
		t.Errorf("geçersiz token: %d", r.code)
	}
	if r := e.do("POST", "/api/v1/sessions", one); r.code != 403 || r.code2(t) != "insufficient_scope" {
		t.Errorf("yönetici token'ı POST: %d %s", r.code, r.body)
	}
	if r := e.do("GET", "/api/v1/state", nil, auth...); r.code != 403 || r.code2(t) != "insufficient_scope" {
		t.Errorf("RADIUS token'ı başka uçta: %d %s", r.code, r.body)
	}
	if r := e.do("GET", "/api/v1/sessions", nil, auth...); r.code != 403 {
		t.Errorf("RADIUS token'ı oturum listesi: %d", r.code)
	}
	for range 2 {
		if r := e.do("POST", "/api/v1/sessions", one, "Authorization", "Bearer "+radiusTok2); r.code != 403 || r.code2(t) != "caller_not_allowed" {
			t.Errorf("izinsiz çağıran: %d %s", r.code, r.body)
		}
	}
	// Retler audit'e tekilleştirilerek girer: Kerberos çakışması (liste ve
	// tek kayıtta aynı IP) bir, izinsiz çağıran (iki deneme) bir.
	if n := auditCount(t, e, "radius_session", "denied"); n != 2 {
		t.Errorf("ret audit'i: %d", n)
	}

	// Maskeleme: oturum listesi, kişi açma (audit), simülasyon. Aynı adlı
	// kullanıcı kuralı RADIUS oturumuna uygulanmaz; listede de görünmez.
	sys := store.Actor{Name: "test"}
	ozel, err := e.app.Store.CreatePolicy(ctx, sys, store.PolicyInput{Name: "OzelKural"})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"12345678901", "ahmet"} {
		if _, err := e.app.Store.CreateRule(ctx, sys, store.RuleInput{Type: "user", Selector: u, PolicyID: ozel.ID}); err != nil {
			t.Fatal(err)
		}
	}
	r = e.do("GET", "/api/v1/sessions", nil, "Authorization", "Bearer "+fullToken)
	if strings.Count(string(r.body), `"policy_name":"OzelKural"`) != 1 {
		t.Errorf("kullanıcı kuralı yalnızca AD oturumunda (ahmet) görünmeli: %s", r.body)
	}
	if r.code != 200 || strings.Contains(string(r.body), "12345678901") || !strings.Contains(string(r.body), `"username":"*******8901"`) ||
		!strings.Contains(string(r.body), `"display_name":"Ayşe Yılmaz"`) || !strings.Contains(string(r.body), `"username":"ahmet"`) {
		t.Fatalf("oturumlar maskeli olmalı: %s", r.body)
	}
	p, err := e.app.Store.LookupPeople(ctx, []string{"12345678901"})
	if err != nil || p["12345678901"].ID == 0 {
		t.Fatal(p, err)
	}
	id := p["12345678901"].ID
	if r := e.do("GET", fmt.Sprintf("/api/v1/people/%d", id), nil); r.code != 403 {
		t.Errorf("logs yetkisi olmadan kişi açılmamalı: %d", r.code)
	}
	r = e.do("GET", fmt.Sprintf("/api/v1/people/%d", id), nil, "Authorization", "Bearer "+fullToken)
	if r.code != 200 || !strings.Contains(string(r.body), `"username":"12345678901"`) || auditCount(t, e, api.EntityPerson, "reveal") != 1 {
		t.Fatalf("kişi açma: %d %s", r.code, r.body)
	}
	// Grup kuralı RADIUS sanal grubuna bağlanır; simülasyon oturumu hesaba katar.
	r = e.do("POST", "/api/v1/rules", map[string]any{"policy_id": 1,
		"selectors": []map[string]any{{"type": "group", "selector": "radius:personel"}}})
	var rule struct{ ID uint32 }
	if r.json(t, &rule); r.code != 201 && r.code != 200 {
		t.Fatalf("kural: %d %s", r.code, r.body)
	}
	r = e.do("POST", "/api/v1/simulate", map[string]any{"ip": "10.99.0.5", "domain": "example.com"}, "Authorization", "Bearer "+fullToken)
	var sim struct {
		RuleID  uint32                                         `json:"rule_id"`
		Session struct{ Source, Username, DisplayName string } `json:"session"`
	}
	r.json(t, &sim)
	if r.code != 200 || strings.Contains(string(r.body), "12345678901") || !strings.Contains(string(r.body), `"display_name":"Ayşe Yılmaz"`) ||
		sim.RuleID != rule.ID || sim.Session.Source != "active" || sim.Session.Username != "*******8901" {
		t.Fatalf("simülasyon (kural #%d): %s", rule.ID, r.body)
	}

	// Silme.
	for _, c := range []struct {
		ip     string
		status int
		code   string
	}{
		{"10.99.0.9", 409, "session_owned_by_kerberos"},
		{"10.60.200.1", 403, "ip_out_of_scope"},
		{"10.99.0.77", 404, "not_found"},
		{"bozuk", 400, "invalid"},
	} {
		if r := e.do("DELETE", "/api/v1/sessions/"+c.ip, nil, auth...); r.code != c.status || r.code2(t) != c.code {
			t.Errorf("silme %s: %d %s", c.ip, r.code, r.body)
		}
	}
	if r := e.do("DELETE", "/api/v1/sessions/10.99.0.5", nil, auth...); r.code != 200 {
		t.Fatalf("silme: %d %s", r.code, r.body)
	}
	// Yönetici (manage) her oturumu silebilir (bugünkü davranış).
	if r := e.do("DELETE", "/api/v1/sessions/10.99.0.9", nil); r.code != 204 && r.code != 200 {
		t.Errorf("yönetici silme: %d %s", r.code, r.body)
	}

	// Graylog'a (slog) tam kullanıcı adı gitmez. RADIUS olaylarında heartbeat
	// olaylarıyla tür çakışan alan adları yok: "groups" (heartbeat'te sayı)
	// yerine radius_groups (metin), "source" (Graylog'un gönderen alanı)
	// yerine session_source.
	logs := e.logs.String()
	if strings.Contains(logs, "12345678901") || !strings.Contains(logs, "session_open") || !strings.Contains(logs, "*******8901") ||
		!strings.Contains(logs, "session_close") {
		t.Errorf("loglar:\n%s", logs)
	}
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, "session_source=radius") {
			continue
		}
		n++
		if strings.Contains(line, " groups=") || strings.Contains(line, " source=") {
			t.Errorf("RADIUS olayında groups/source alanı: %s", line)
		}
		if strings.Contains(line, "event=session_open") && !strings.Contains(line, "radius_groups=radius:") {
			t.Errorf("radius_groups metin olmalı: %s", line)
		}
	}
	if n < 3 { // iki açılış, bir kapanış
		t.Errorf("RADIUS olayı sayısı: %d\n%s", n, logs)
	}
	mfs, _ := e.app.Metrics.Gather()
	found := false
	for _, mf := range mfs {
		found = found || mf.GetName() == "adfilter_radius_sessions_total"
	}
	if !found {
		t.Error("adfilter_radius_sessions_total metriği yok")
	}
}

// Yapılandırılmamışsa uç kapalıdır.
func TestRadiusDisabled(t *testing.T) {
	e := startApp(t)
	if r := e.do("POST", "/api/v1/sessions", map[string]any{"ip": "10.99.0.5", "username": "x"}); r.code != 404 {
		t.Errorf("kapalı özellik: %d %s", r.code, r.body)
	}
}

// Geçersiz kayıt saklanmaz; saklansa bile derleyici onu atlar (state.BuildPartial).
func TestRadiusInvalidNotStored(t *testing.T) {
	e := startRadius(t)
	auth := []string{"Authorization", "Bearer " + radiusTok}
	e.do("POST", "/api/v1/sessions", map[string]any{"ip": "10.99.0.8", "username": "@misafir"}, auth...)
	list, err := e.app.Store.ListSessions(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(list, func(x store.Session) bool { return x.IP == netip.MustParseAddr("10.99.0.8") }) {
		t.Fatal("geçersiz oturum saklanmamalı")
	}
}
