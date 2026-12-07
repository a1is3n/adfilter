package apiserver

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/policy"
	"github.com/a1is3n/adfilter/internal/store"
)

const viewToken = "test-view-token-0123456789abcdefgh"

// KVKK: kullanıcı adı içeren veriler yalnızca logs yetkisine döner.
func TestPrivacy(t *testing.T) {
	e := startAppWith(t, func(c *Config) {
		withLogTokens(c)
		c.Admins = append(c.Admins, api.AdminToken{Name: "izleyici", Token: viewToken, Permissions: []string{api.PermView}})
	})
	ctx := context.Background()
	st := e.app.Store
	sys := store.Actor{Name: "test"}
	if _, err := st.UpsertSession(ctx, policy.Session{IP: mustAddr("10.1.2.3"), Username: "ahmet", Groups: []policy.Group{{Name: "Muhasebe"}},
		LastSeen: time.Now()}, "heartbeat"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "user", Selector: "veli", PolicyID: 1, Comment: "Veli Bey"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{Type: "ip", Selector: "10.9.9.9", PolicyID: 1}); err != nil {
		t.Fatal(err)
	}
	// Çok seçicili kural: kullanıcı seçicileri ve kuralın açıklaması gizlenir,
	// grup seçicisi görünür. Simülasyonda eşleşen seçici "user:ahmet" olur.
	if _, err := st.CreateRule(ctx, sys, store.RuleInput{PolicyID: 1, Comment: "Zeynep Hanım", Selectors: []store.RuleSelectorInput{
		{Type: "group", Selector: "Satis"}, {Type: "user", Selector: "zeynep"}, {Type: "user", Selector: "ahmet"}}}); err != nil {
		t.Fatal(err)
	}
	st.RecordAudit(ctx, store.Actor{Name: "mehmet", RemoteAddr: "10.1.1.1"}, "login_failed", "web", "", map[string]string{"reason": "parola"})
	e.do("DELETE", "/api/v1/sessions/10.1.2.3", nil) // audit: oturumun kullanıcısı
	st.UpsertSession(ctx, policy.Session{IP: mustAddr("10.1.2.3"), Username: "ahmet", LastSeen: time.Now()}, "heartbeat")

	// Oturum listesi: yalnızca logs; izleyici ve yönetici 403, sayı durumda.
	for _, tok := range []string{viewToken, adminToken} {
		if r := e.do("GET", "/api/v1/sessions", nil, bearer(tok)...); r.code != http.StatusForbidden {
			t.Errorf("oturumlar (%s...): %d", tok[:10], r.code)
		}
	}
	if r := e.do("GET", "/api/v1/sessions", nil, bearer(logsToken)...); r.code != 200 || !strings.Contains(string(r.body), `"ahmet"`) {
		t.Errorf("logs: %d %s", r.code, r.body)
	}
	var status struct {
		ActiveSessions int `json:"active_sessions"`
	}
	r := e.do("GET", "/api/v1/status", nil, bearer(viewToken)...)
	r.json(t, &status)
	if r.code != 200 || status.ActiveSessions != 1 || strings.Contains(string(r.body), `"ahmet"`) {
		t.Errorf("durum: %d %s", r.code, r.body)
	}

	// Simülasyon: IP'deki aktif oturumun kullanıcısı gizlenir.
	sim := map[string]any{"ip": "10.1.2.3", "domain": "example.com"}
	if r := e.do("POST", "/api/v1/simulate", sim, bearer(viewToken)...); !strings.Contains(string(r.body), `"username":"(gizli)"`) ||
		strings.Contains(string(r.body), "ahmet") || strings.Contains(string(r.body), "Muhasebe") {
		t.Errorf("simülasyon (izleyici): %s", r.body)
	}
	if r := e.do("POST", "/api/v1/simulate", sim, bearer(bothToken)...); !strings.Contains(string(r.body), `"username":"ahmet"`) ||
		!strings.Contains(string(r.body), `"selector":"user:ahmet"`) {
		t.Errorf("simülasyon (logs): %s", r.body)
	}
	// Kullanıcı belirterek simülasyon (dizinden grup okuma, kişiye özel kuralın
	// sonucu) yalnızca izleyiciye kapalıdır; manage veya logs yapabilir.
	byUser := map[string]any{"ip": "10.1.2.3", "domain": "example.com", "username": "veli"}
	if r := e.do("POST", "/api/v1/simulate", byUser, bearer(viewToken)...); r.code != 403 {
		t.Errorf("izleyici kullanıcı belirterek simülasyon yapamamalı: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/simulate", byUser, bearer(adminToken)...); r.code != 200 {
		t.Errorf("manage kullanıcı belirterek simülasyon yapabilmeli: %d %s", r.code, r.body)
	}

	// Kurallar: yalnızca izleyici için kullanıcı kuralı seçicisi gizlenir.
	r = e.do("GET", "/api/v1/rules", nil, bearer(viewToken)...)
	if strings.Contains(string(r.body), "veli") || strings.Contains(string(r.body), "Veli Bey") || !strings.Contains(string(r.body), "10.9.9.9") ||
		strings.Contains(string(r.body), "zeynep") || strings.Contains(string(r.body), "Zeynep") || strings.Contains(string(r.body), `"ahmet"`) ||
		!strings.Contains(string(r.body), "Satis") {
		t.Errorf("kurallar (izleyici): %s", r.body)
	}
	if r := e.do("GET", "/api/v1/rules", nil); !strings.Contains(string(r.body), `"veli"`) {
		t.Errorf("kurallar (yönetici): %s", r.body)
	}

	// Denetim kaydı: logs olmayan yönetici başarısız giriş kullanıcı adını ve
	// oturumun kullanıcısını görmez; logs yetkisi görür.
	r = e.do("GET", "/api/v1/audit?limit=100", nil)
	if strings.Contains(string(r.body), "mehmet") || strings.Contains(string(r.body), `"Username":"ahmet"`) || !strings.Contains(string(r.body), "(gizli)") ||
		strings.Contains(string(r.body), "zeynep") || strings.Contains(string(r.body), "Zeynep") || !strings.Contains(string(r.body), "Satis") {
		t.Errorf("audit (manage): %s", r.body)
	}
	r = e.do("GET", "/api/v1/audit?limit=100", nil, bearer(bothToken)...)
	if !strings.Contains(string(r.body), "mehmet") || !strings.Contains(string(r.body), `"Username":"ahmet"`) {
		t.Errorf("audit (manage+logs): %s", r.body)
	}
}
