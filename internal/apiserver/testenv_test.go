package apiserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/a1is3n/adfilter/internal/api"
	"github.com/a1is3n/adfilter/internal/filter"
	"github.com/a1is3n/adfilter/internal/testdb"
)

const (
	adminToken = "test-admin-token-0123456789abcdef"
	// fullToken manage + logs yetkilidir (oturum listesi ve gizlenmemiş audit).
	fullToken    = "test-full-token-0123456789abcdefgh"
	metricsToken = "test-metrics-token-0123456789abcdef"
)

// testLog test çıktısına yazan bir slog.Logger'dır.
type testWriter struct {
	t  testing.TB
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	return len(p), nil
}

func (w *testWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

type env struct {
	t    *testing.T
	app  *App
	cfg  *Config
	http *http.Client
	logs *testWriter
}

func startApp(t *testing.T) *env {
	t.Helper()
	return startAppWith(t, nil)
}

// startAppWith yapılandırmayı mod ile değiştirerek uygulamayı başlatır.
func startAppWith(t *testing.T, mod func(*Config)) *env {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "secret_key")
	os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32))), 0o600)
	cfg := &Config{
		SecretKeyFile: keyFile,
		Listen:        "127.0.0.1:0", NodeListen: "127.0.0.1:0", DataDir: t.TempDir(),
		TLS:         TLSConfig{DevSelfSigned: true},
		DatabaseURL: testdb.NewURL(t),
		Admins: []api.AdminToken{{Name: "ahmet", Token: adminToken},
			{Name: "tam", Token: fullToken, Permissions: []string{api.PermManage, api.PermLogs}}},
		ChangesRetention: time.Hour,
		StreamKeepalive:  200 * time.Millisecond,
		Web:              WebConfig{Hosts: []string{"127.0.0.1"}},
		Metrics:          MetricsConfig{Token: metricsToken},
	}
	if mod != nil {
		mod(cfg)
	}
	logs := &testWriter{t: t}
	app, err := Start(context.Background(), cfg, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("API logları:\n%s", logs.String())
		}
	})
	pem, _ := os.ReadFile(app.CertFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	e := &env{t: t, app: app, cfg: cfg, logs: logs,
		http: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
	t.Cleanup(e.http.CloseIdleConnections) // app.Close'dan önce çalışır
	return e
}

type resp struct {
	code   int
	header http.Header
	body   []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("JSON çözülemedi (%d): %v\n%s", r.code, err, r.body)
	}
}

func (r resp) errMsg() string {
	var e struct{ Error string }
	json.Unmarshal(r.body, &e)
	return e.Error
}

// do bir REST isteği gönderir. body string ise düz metin, değilse JSON olarak gider.
func (e *env) do(method, path string, body any, headers ...string) resp {
	e.t.Helper()
	var rd io.Reader
	ctype := "application/json"
	switch b := body.(type) {
	case nil:
	case string:
		rd, ctype = strings.NewReader(b), "text/plain"
	default:
		buf, _ := json.Marshal(b)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, "https://"+e.app.APIAddr.String()+path, rd)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			req.Header.Del(headers[i])
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	res, err := e.http.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, b}
}

// eventually koşul sağlanana kadar (en çok 5 sn) bekler.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	eventuallyWithin(t, 5*time.Second, what, cond)
}

func eventuallyWithin(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("zaman aşımı: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func newReq(url, token string) (*http.Request, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func filterPolicy(id uint32) filter.Policy { return filter.Policy{ID: id, Name: "p"} }
