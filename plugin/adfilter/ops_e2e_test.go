package adfilter

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	coretest "github.com/coredns/coredns/test"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/apiserver"
	"github.com/a1is3n/adfilter/internal/mail"
	"github.com/a1is3n/adfilter/internal/mail/mailtest"
	"github.com/a1is3n/adfilter/internal/nodestatus"
	"github.com/a1is3n/adfilter/internal/store"
	"github.com/a1is3n/adfilter/internal/testdb"
)

// gelfSink null baytla ayrılmış GELF mesajlarını toplar.
type gelfSink struct {
	addr string
	mu   sync.Mutex
	msgs []map[string]any
}

func startGELF(t *testing.T) *gelfSink {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	g := &gelfSink{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					b, err := r.ReadBytes(0)
					if err != nil {
						return
					}
					var m map[string]any
					if json.Unmarshal(b[:len(b)-1], &m) == nil {
						g.mu.Lock()
						g.msgs = append(g.msgs, m)
						g.mu.Unlock()
					}
				}
			}()
		}
	}()
	return g
}

func (g *gelfSink) find(match func(m map[string]any) bool) map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, m := range g.msgs {
		if match(m) {
			return m
		}
	}
	return nil
}

var insecureClient = &http.Client{Timeout: 10 * time.Second,
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test

// mailText e-postanın çözülmüş konusu ve gövdesidir.
func mailText(m mailtest.Mail) string {
	head, body, _ := strings.Cut(m.Data, "\r\n\r\n")
	var subj string
	for _, l := range strings.Split(head, "\r\n") {
		if v, ok := strings.CutPrefix(l, "Subject: "); ok {
			subj, _ = new(mime.WordDecoder).DecodeHeader(v)
		}
	}
	b, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	return subj + "\n" + string(b)
}

// TestE2EOps: düğüm durum raporu, Graylog (GELF) iletimi, e-posta uyarıları
// (düğüm bağlantı kaybı ve düzelme, acil durum dönemi), sistem durumu ve
// /metrics koruması.
func TestE2EOps(t *testing.T) {
	ctx := context.Background()
	const adminTok = "test-admin-token-0123456789abcdef"
	const metricsTok = "metrics-token-0123456789abcdef"
	cfg := &apiserver.Config{
		Listen: "127.0.0.1:0", NodeListen: "127.0.0.1:0", DataDir: t.TempDir(),
		TLS: apiserver.TLSConfig{DevSelfSigned: true}, DatabaseURL: testdb.NewURL(t),
		Admins:           []api.AdminToken{{Name: "ahmet", Token: adminTok}},
		ChangesRetention: time.Hour, StreamKeepalive: time.Second,
		Metrics: apiserver.MetricsConfig{Token: metricsTok, Allow: []string{"127.0.0.1/32"}},
		Alerts:  apiserver.AlertsConfig{CheckInterval: 200 * time.Millisecond, NodeDownAfter: time.Second},
	}
	app, err := apiserver.Start(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	sys := store.Actor{Name: "test", RemoteAddr: "10.9.8.7"}
	gl := startGELF(t)
	waitLong := func(what string, d time.Duration, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("zaman aşımı: %s", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	smtp := mailtest.Start(t, false)

	st, _ := app.Store.GetSettings(ctx)
	st.GELFAddress = gl.addr
	if _, err := app.Store.UpdateSettings(ctx, sys, st.Settings, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Store.UpdateNotify(ctx, sys, store.NotifySettings{
		SMTP:          mail.Config{Host: smtp.Host, Port: smtp.Port, Security: mail.SecurityNone, From: "adfilter@example.com"},
		AlertsEnabled: true, AlertRecipients: []string{"it@example.com"}}, false, 0); err != nil {
		t.Fatal(err)
	}
	// API göndericisi ayarı en geç 5 sn'de alır; sonraki audit kaydı Graylog'a gider.
	waitLong("GELF ayarı", 10*time.Second, func() bool {
		return gl.find(func(m map[string]any) bool { return m["short_message"] == "Graylog göndericisi ayarlandı" }) != nil
	})
	_, token, _ := app.Store.CreateNodeToken(ctx, sys, "dns1")
	old := ControlPlaneDownAfter
	ControlPlaneDownAfter = 500 * time.Millisecond
	t.Cleanup(func() { ControlPlaneDownAfter = old })
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(tokenFile, []byte(token), 0o600)
	up := startUpstream(t)
	corefile := fmt.Sprintf(`.:0 {
	bind 127.0.0.1
	adfilter {
		api %s
		token_file %s
		ca_file %s
		state_dir %s
		node_name e2e-ops
		startup_timeout 10s
		on_unavailable fail_closed
	}
	forward . %s
}`, app.NodeAddr, tokenFile, app.CertFile, filepath.Join(dir, "state"), up.addr)
	inst, _, _, err := coretest.CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			inst.Stop()
		}
	}()

	// Düğüm bağlanınca durum raporu gönderir.
	var tokID int32
	toks, _ := app.Store.ListNodeTokens(ctx)
	for _, x := range toks {
		if x.Name == "dns1" {
			tokID = x.ID
		}
	}
	waitLong("durum raporu", 5*time.Second, func() bool { _, ok := app.NodeStatus.Get(tokID); return ok })
	e, _ := app.NodeStatus.Get(tokID)
	if e.Report.Node != "e2e-ops" || e.Report.Version == 0 || e.Name != "dns1" {
		t.Errorf("rapor %+v", e)
	}

	// Graylog: API audit kaydı ve servis logları ile düğümün logları gelir.
	waitLong("GELF", 12*time.Second, func() bool {
		return gl.find(func(m map[string]any) bool {
			return m["_service"] == "adfilter-api" && m["_event"] == "audit" && m["_action"] == "create" &&
				m["_user"] == "test" && m["_source_ip"] == "10.9.8.7"
		}) != nil && gl.find(func(m map[string]any) bool {
			return m["_service"] == "adfilter-dns" && m["_node"] == "e2e-ops"
		}) != nil && gl.find(func(m map[string]any) bool {
			return m["_service"] == "adfilter-api" && m["_event"] == "node_connected"
		}) != nil
	})

	// Sistem durumu
	get := func(path, tok string, port net.Addr) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", "https://"+port.String()+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		req.Host = "localhost" // panel adı (SPN yok => localhost)
		res, err := insecureClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}
	code, body := get("/api/v1/status", adminTok, app.APIAddr)
	var doc apiserver.StatusDoc
	if code != 200 || json.Unmarshal(body, &doc) != nil || len(doc.Nodes) != 1 || !doc.Nodes[0].Connected ||
		doc.Nodes[0].Report == nil || doc.GELF.Address != gl.addr {
		t.Fatalf("durum %d %s", code, body)
	}

	// /metrics: token ve izinli IP gerekir.
	if code, _ := get("/metrics", "", app.NodeAddr); code != http.StatusUnauthorized {
		t.Errorf("token'sız /metrics: %d", code)
	}
	if code, body := get("/metrics", metricsTok, app.NodeAddr); code != 200 || !strings.Contains(string(body), "adfilter_gelf_sent_total") {
		t.Errorf("/metrics: %d", code)
	}

	// Düğüm kopar: uyarı e-postası bir kez gider; geri gelince "düzeldi".
	// (Stop kapanış kancalarını çalıştırmaz; süreç kapanışındaki gibi çağrılır.)
	inst.Stop()
	inst.ShutdownCallbacks()
	stopped = true
	txt := mailText(smtp.Wait(t, 15*time.Second))
	if !strings.Contains(txt, "KRİTİK: DNS düğümü dns1 kontrol düzlemine bağlı değil") {
		t.Fatalf("uyarı e-postası:\n%s", txt)
	}
	smtp.None(t, time.Second)
	inst, _, _, err = coretest.CoreDNSServerAndPorts(corefile)
	if err != nil {
		t.Fatal(err)
	}
	stopped = false
	if txt := mailText(smtp.Wait(t, 15*time.Second)); !strings.Contains(txt, "DÜZELDİ: DNS düğümü dns1") {
		t.Fatalf("düzeldi e-postası:\n%s", txt)
	}

	// Acil durum dönemi (düğüm bağlanınca bildirir) bir kez e-postayla bildirilir.
	start := time.Now().Add(-10 * time.Minute)
	e, _ = app.NodeStatus.Get(tokID)
	e.Report.Emergency = []nodestatus.Episode{{Start: start, End: start.Add(5 * time.Minute), Loaded: []string{"malware"}}}
	app.NodeStatus.Put(e)
	if txt := mailText(smtp.Wait(t, 10*time.Second)); !strings.Contains(txt, "dns1 acil durum modunda çalıştı") ||
		!strings.Contains(txt, "malware") {
		t.Fatalf("acil durum e-postası:\n%s", txt)
	}
	smtp.None(t, time.Second)

	// API düşer ve geri gelmezse düğüm Graylog'a bir kez control_plane_down gönderir.
	app.Close()
	waitLong("control_plane_down", 10*time.Second, func() bool {
		return gl.find(func(m map[string]any) bool {
			return m["_service"] == "adfilter-dns" && m["_event"] == "control_plane_down" && m["level"] == float64(3)
		}) != nil
	})
}
