// Package webui, derlenmiş web arayüzünü (web/ → Vite) API binary'sine gömer
// ve sunar. Derleme çıktısı repoya girmez: Dockerfile.api arayüzü Node
// imajında derleyip ui/ dizinine kopyalar. Yerel derlemede ui/ yalnızca
// placeholder.html içerir ve o sayfa gösterilir.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

//go:embed all:ui
var embedded embed.FS

// csp: yalnızca aynı kaynaktan script, stil ve bağlantı; satır içi script yok.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

// Handler arayüzü sunar. dir boş değilse dosyalar diskten okunur
// (geliştirme: web/dist).
func Handler(dir string) http.Handler {
	var root fs.FS
	if dir != "" {
		root = os.DirFS(dir)
	} else {
		root, _ = fs.Sub(embedded, "ui")
	}
	files := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "yöntem desteklenmiyor", http.StatusMethodNotAllowed)
			return
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if strings.HasPrefix(p, "assets/") {
			if _, err := fs.Stat(root, p); err == nil {
				// Vite dosya adlarında içerik özeti vardır.
				h.Set("Cache-Control", "public, max-age=31536000, immutable")
				files.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		if p != "" && p != "index.html" {
			if st, err := fs.Stat(root, p); err == nil && !st.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}
		// SPA: diğer tüm yollar index.html'e düşer (istemci yönlendirmesi).
		index := "index.html"
		if _, err := fs.Stat(root, index); err != nil {
			index = "placeholder.html"
		}
		b, err := fs.ReadFile(root, index)
		if err != nil {
			http.Error(w, "arayüz bulunamadı", http.StatusNotFound)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		w.Write(b)
	})
}
