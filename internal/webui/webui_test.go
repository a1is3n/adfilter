package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func get(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

func TestHandler(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "assets"), 0o755)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>arayuz</html>"), 0o644)
	os.WriteFile(filepath.Join(dir, "assets", "index-abc.js"), []byte("console.log(1)"), 0o644)
	os.WriteFile(filepath.Join(dir, "favicon.svg"), []byte("<svg/>"), 0o644)
	h := Handler(dir)

	for _, p := range []string{"/", "/kurallar", "/sorgu-logu", "/index.html"} {
		w := get(t, h, "GET", p)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "arayuz") || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q %v", p, w.Code, w.Body, w.Header())
		}
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") ||
			!strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
			t.Errorf("CSP: %s", csp)
		}
		if w.Header().Get("X-Frame-Options") != "DENY" {
			t.Error("X-Frame-Options")
		}
	}
	w := get(t, h, "GET", "/assets/index-abc.js")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("asset: %d %v", w.Code, w.Header())
	}
	if w := get(t, h, "GET", "/assets/yok.js"); w.Code != 404 {
		t.Errorf("olmayan asset SPA'ya düşmemeli: %d", w.Code)
	}
	if w := get(t, h, "GET", "/favicon.svg"); w.Code != 200 || w.Body.String() != "<svg/>" {
		t.Errorf("favicon: %d", w.Code)
	}
	if w := get(t, h, "GET", "/../../etc/passwd"); strings.Contains(w.Body.String(), "root:") {
		t.Error("dizin dışına çıkılmamalı")
	}
	if w := get(t, h, "POST", "/"); w.Code != 405 {
		t.Errorf("POST: %d", w.Code)
	}

	// Gömülü: derleme yoksa bilgi sayfası.
	if w := get(t, Handler(""), "GET", "/kurallar"); w.Code != 200 || !strings.Contains(w.Body.String(), "make ui") {
		t.Errorf("placeholder: %d %s", w.Code, w.Body)
	}
}
