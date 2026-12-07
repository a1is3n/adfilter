// adfilter-api, adfilter kontrol düzlemidir.
//
//	adfilter-api [-config api.yaml]          sunucuyu çalıştırır
//	adfilter-api dev-cert -out DIR -hosts a,b geliştirme sertifikası üretir
//	adfilter-api healthcheck [-url URL]       konteyner sağlık denetimi
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/a1is3n/adfilter/internal/apiserver"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "dev-cert":
			os.Exit(devCert(os.Args[2:]))
		case "healthcheck":
			os.Exit(healthcheck(os.Args[2:]))
		}
	}
	cfgPath := flag.String("config", os.Getenv("ADFILTER_CONFIG"), "YAML yapılandırma dosyası")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	cfg, err := apiserver.LoadConfig(*cfgPath)
	if err != nil {
		log.Error("yapılandırma okunamadı", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	app, err := apiserver.Start(ctx, cfg, log)
	if err != nil {
		log.Error("başlatılamadı", "err", err)
		os.Exit(1)
	}
	<-ctx.Done()
	log.Info("kapatılıyor")
	app.Close()
}

func devCert(args []string) int {
	fs := flag.NewFlagSet("dev-cert", flag.ExitOnError)
	out := fs.String("out", "secrets/tls", "çıktı dizini")
	hosts := fs.String("hosts", "adfilter-api", "virgülle ayrılmış ek adlar/IP'ler")
	fs.Parse(args)
	if err := apiserver.WriteDevCert(*out, strings.Split(*hosts, ",")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("%s/cert.pem ve %s/key.pem yazıldı (yalnızca geliştirme içindir)\n", *out, *out)
	return 0
}

// healthcheck distroless imajda curl olmadığı için yerel /readyz'yi sorgular.
// Sertifika doğrulanmaz: yalnızca aynı konteynerdeki sürece bağlanılır.
func healthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	url := fs.String("url", "https://127.0.0.1:443/readyz", "denetlenecek adres")
	fs.Parse(args)
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // yalnızca loopback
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
