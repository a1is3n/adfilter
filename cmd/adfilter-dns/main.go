// adfilter-dns, adfilter plugin'i ile derlenmiş CoreDNS'tir.
//
// -conf ile verilen Corefile, CoreDNS'e verilmeden önce internal/corefileenv
// ile genişletilir ({$X} zorunlu, {$X:-} opsiyonel, {$X:-varsayılan}) ve
// CoreDNS'e stdin üzerinden aktarılır.
//
//	adfilter-dns -conf Corefile          sunucuyu çalıştırır
//	adfilter-dns healthcheck [-url URL]  konteyner sağlık denetimi
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/coredns/coredns/core/dnsserver"
	_ "github.com/coredns/coredns/core/plugin" // standart CoreDNS plugin'leri
	"github.com/coredns/coredns/coremain"

	"github.com/a1is3n/adfilter/internal/corefileenv"
	"github.com/a1is3n/adfilter/plugin/adfilter"
)

func init() {
	dnsserver.Directives = adfilter.InsertDirective(dnsserver.Directives)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(os.Args[2:]))
	}
	if err := expandCorefile(); err != nil {
		fmt.Fprintln(os.Stderr, "Corefile:", err)
		os.Exit(1)
	}
	coremain.Run()
}

// confArg -conf argümanının indeksini ve değerini bulur. flag paketindeki
// gibi son verilen geçerlidir (ENTRYPOINT'teki -conf, komutta ezilebilir).
func confArg(args []string) (idx int, path string, inline bool) {
	idx = -1
	for i, a := range args {
		for _, p := range []string{"-conf", "--conf"} {
			if a == p && i+1 < len(args) {
				idx, path, inline = i+1, args[i+1], false
			}
			if v, ok := strings.CutPrefix(a, p+"="); ok {
				idx, path, inline = i, v, true
			}
		}
	}
	return idx, path, inline
}

// infoFlags Corefile okunmadan çıkan bayraklardır; bunlarda genişletme yapılmaz.
var infoFlags = []string{"-version", "--version", "-plugins", "--plugins", "-h", "-help", "--help"}

func expandCorefile() error {
	for _, a := range os.Args[1:] {
		if slices.Contains(infoFlags, a) {
			return nil
		}
	}
	idx, path, inline := confArg(os.Args)
	if idx < 0 || path == "stdin" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text, err := corefileenv.Expand(string(data), os.LookupEnv)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	go func() {
		w.WriteString(text)
		w.Close()
	}()
	os.Stdin = r
	if inline {
		os.Args[idx] = "-conf=stdin"
	} else {
		os.Args[idx] = "stdin"
	}
	return nil
}

// healthcheck distroless imajda curl olmadığı için CoreDNS ready plugin'ini
// (Corefile'da ready :8181) yerelde sorgular. Sunucu, kontrol düzleminden
// (veya diskteki snapshot ya da acil durum yapılandırmasıyla) ilk durumu
// yükleyip dinlemeye başlayınca 200 döner.
func healthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:8181/ready", "denetlenecek adres")
	fs.Parse(args)
	c := &http.Client{Timeout: 3 * time.Second}
	res, err := c.Get(*url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, res.Status)
		return 1
	}
	return 0
}
