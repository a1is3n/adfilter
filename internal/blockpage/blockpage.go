// Package blockpage, DNS filtresinin engelleme sayfasıdır. Engellenen bir
// domain, politika "block_page" cevabı verdiğinde filtre sunucusunun IP'sine
// çözülür; tarayıcı bu adla gelir ve sayfa hangi domainin, hangi kategori ve
// kural yüzünden engellendiğini gösterir.
//
// Sayfa tek başınadır: dış kaynak, script ve çerez yoktur; stil satır içidir
// ve CSP'de özetiyle izinlidir. HTTPS'te tarayıcı sertifika uyarısı gösterir
// (sertifika filtre sunucusunundur; anlık sertifika üretilmez).
package blockpage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultContact "Erişim talebi" bağlantısının varsayılan adresidir; boş =>
// ayarlardan adres girilmedikçe bağlantı gösterilmez.
const DefaultContact = ""

// Data sayfanın içeriğidir.
type Data struct {
	Domain   string
	Blocked  bool   // false: karar şu an engel değil (önbellek, CNAME, değişmiş kural)
	Category string // ör. "kumar (gambling)"
	Rule     string // ör. "Grup kuralı: Muhasebe (#4)"; varsayılan politika için boş
	Policy   string
	Reason   string // kararın açıklaması
	Username string // çok kullanıcılı IP'lerde boş
	ClientIP string
	Time     time.Time
	Contact  string // e-posta
}

const style = `
:root{color-scheme:light dark;--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#64748b;--line:#e2e8f0;--accent:#b91c1c;--btn:#0f766e}
@media (prefers-color-scheme:dark){:root{--bg:#020617;--card:#0f172a;--fg:#f1f5f9;--muted:#94a3b8;--line:#1e293b;--accent:#f87171;--btn:#0d9488}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 "Segoe UI",system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}
main{background:var(--card);border:1px solid var(--line);border-radius:14px;max-width:560px;width:100%;padding:28px 28px 22px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.icon{width:44px;height:44px;border-radius:10px;background:var(--accent);display:flex;align-items:center;justify-content:center;margin-bottom:14px}
h1{font-size:20px;margin:0 0 4px}p{margin:0 0 14px;color:var(--muted)}
.domain{font:600 17px/1.4 ui-monospace,Consolas,monospace;word-break:break-all;color:var(--fg);margin:14px 0 18px}
dl{display:grid;grid-template-columns:120px 1fr;gap:6px 12px;margin:0 0 20px;font-size:14px}dt{color:var(--muted)}dd{margin:0;word-break:break-word}
a.btn{display:inline-block;background:var(--btn);color:#fff;text-decoration:none;padding:9px 16px;border-radius:8px;font-weight:600;font-size:14px}
footer{margin-top:18px;font-size:12px;color:var(--muted)}`

var styleHash = func() string {
	h := sha256.Sum256([]byte(style))
	return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}()

// CSP sayfanın içerik güvenliği politikasıdır.
var CSP = "default-src 'none'; style-src " + styleHash + "; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var tmpl = template.Must(template.New("blok").Funcs(template.FuncMap{
	"tarih": func(t time.Time) string {
		loc, err := time.LoadLocation("Europe/Istanbul")
		if err != nil {
			loc = time.UTC
		}
		return t.In(loc).Format("02.01.2006 15:04:05")
	},
}).Parse(`<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Erişim engellendi</title><style>{{.Style}}</style></head>
<body><main>
<div class="icon"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/></svg></div>
<h1>Bu siteye erişim engellendi</h1>
<p>Kurumun internet kullanım politikası gereği aşağıdaki adres DNS filtresi tarafından engellendi.</p>
<div class="domain">{{.D.Domain}}</div>
<dl>
{{- if .D.Blocked}}
{{- if .D.Category}}<dt>Kategori</dt><dd>{{.D.Category}}</dd>{{end}}
<dt>Kural</dt><dd>{{if .D.Rule}}{{.D.Rule}}{{else}}Varsayılan politika{{end}}</dd>
{{- if .D.Policy}}<dt>Politika</dt><dd>{{.D.Policy}}</dd>{{end}}
{{- else}}
<dt>Durum</dt><dd>Bu adres şu an sizin için engelli görünmüyor. Engel bir CNAME yönlendirmesinden gelmiş veya kural yeni değişmiş olabilir; birkaç dakika sonra tekrar deneyin.</dd>
{{- end}}
{{- if .D.Username}}<dt>Kullanıcı</dt><dd>{{.D.Username}}</dd>{{end}}
<dt>IP adresi</dt><dd>{{.D.ClientIP}}</dd>
<dt>Zaman</dt><dd>{{tarih .D.Time}}</dd>
</dl>
{{- if .D.Contact}}
<a class="btn" href="{{.Mailto}}">Erişim talebinde bulun</a>
{{- end}}
<footer>Bu adrese iş için erişmeniz gerekiyorsa talep gönderin; talebiniz BT tarafından değerlendirilir.</footer>
</main></body></html>
`))

// Mailto "Erişim talebi" bağlantısıdır: konu satırında domain ve kategori,
// gövdede kullanıcı, IP ve zaman hazır gelir.
func (d *Data) Mailto() template.URL {
	subject := "Erişim talebi: " + d.Domain
	if d.Category != "" {
		subject += " (" + d.Category + ")"
	}
	var body strings.Builder
	body.WriteString("Domain: " + d.Domain + "\n")
	if d.Category != "" {
		body.WriteString("Kategori: " + d.Category + "\n")
	}
	if d.Rule != "" {
		body.WriteString("Kural: " + d.Rule + "\n")
	}
	if d.Username != "" {
		body.WriteString("Kullanıcı: " + d.Username + "\n")
	}
	body.WriteString("IP: " + d.ClientIP + "\nZaman: " + d.Time.UTC().Format(time.RFC3339) + "\n\nErişim gerekçesi:\n")
	// Boşluklar "+" olmasın diye PathEscape (posta istemcileri "+"yı olduğu gibi gösterir).
	return template.URL("mailto:" + url.PathEscape(d.Contact) + "?subject=" + url.PathEscape(subject) +
		"&body=" + url.PathEscape(body.String()))
}

// Render sayfayı yazar (403). Çerez yazılmaz, önbelleğe alınmaz.
func Render(w http.ResponseWriter, d Data) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, map[string]any{"D": &d, "Style": template.CSS(style), "Mailto": d.Mailto()}); err != nil {
		http.Error(w, "engellendi", http.StatusForbidden)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", CSP)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusForbidden)
	w.Write(buf.Bytes())
}
