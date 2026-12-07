package adfilter

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"

	"github.com/a1is3n/adfilter/internal/corefileenv"
)

// adfilterBlock Corefile'daki adfilter bloğunu (iç içe blok yok) döner.
func adfilterBlock(t *testing.T, corefile string) string {
	t.Helper()
	i := strings.Index(corefile, "    adfilter ")
	if i < 0 {
		t.Fatal("adfilter bloğu yok")
	}
	j := strings.Index(corefile[i:], "\n    }")
	if j < 0 {
		t.Fatal("adfilter bloğu kapanmıyor")
	}
	return corefile[i : i+j+6]
}

// deploy/ altındaki Corefile'lar, docker compose ortam değişkenleriyle
// genişletildikten sonra adfilter ayarları olarak geçerli olmalı.
func TestDeployCorefiles(t *testing.T) {
	env := map[string]string{"ADFILTER_API": "adfilter-api:8443", "AD_DOMAIN": "example.internal", "AD_DNS_1": "10.0.0.10"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	load := func(name string) string {
		b, err := os.ReadFile("../../deploy/" + name)
		if err != nil {
			t.Fatal(err)
		}
		s, err := corefileenv.Expand(string(b), lookup)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return s
	}

	o, err := parse(caddy.NewTestController("dns", adfilterBlock(t, load("Corefile"))))
	if err != nil {
		t.Fatalf("Corefile: %v", err)
	}
	if o.api != "adfilter-api:8443" || o.log.url != "https://clickhouse:9443" || o.log.passwordFile != "/run/secrets/clickhouse_node_password" ||
		o.log.caFile != "/run/secrets/tls_ca" || o.log.spoolDir != "/var/lib/adfilter/logspool" || o.log.spoolMax != 1<<30 ||
		o.log.flush != time.Second || o.log.queue != 100000 || o.log.batch != 10000 {
		t.Errorf("Corefile: %+v", o.log)
	}
	if o.sessionHold != 8*time.Hour {
		t.Errorf("session_hold: %s", o.sessionHold)
	}
	if o.gelfAddress != "" || o.gelfTLS {
		t.Errorf("GELF varsayılan olarak kapalı olmalı: %q %v", o.gelfAddress, o.gelfTLS)
	}
	env["ADFILTER_GELF_ADDRESS"], env["ADFILTER_GELF_TLS"] = "graylog.example.internal:12201", "true"
	if o, err := parse(caddy.NewTestController("dns", adfilterBlock(t, load("Corefile")))); err != nil ||
		o.gelfAddress != "graylog.example.internal:12201" || !o.gelfTLS {
		t.Errorf("GELF: %+v %v", o, err)
	}
	if c := load("Corefile"); !strings.Contains(c, "prometheus 127.0.0.1:9153") {
		t.Error("düğüm metrikleri yalnızca loopback'te olmalı")
	}
	env["ADFILTER_LOG_URL"], env["ADFILTER_LOG_SPOOL_MAX"] = "https://filtre.example.internal:9443", "256MB"
	if o, err := parse(caddy.NewTestController("dns", adfilterBlock(t, load("Corefile")))); err != nil ||
		o.log.url != "https://filtre.example.internal:9443" || o.log.spoolMax != 256<<20 {
		t.Errorf("uzak düğüm: %+v %v", o, err)
	}
	delete(env, "ADFILTER_LOG_URL")

	o, err = parse(caddy.NewTestController("dns", adfilterBlock(t, load("Corefile.static"))))
	if err != nil {
		t.Fatalf("Corefile.static: %v", err)
	}
	if o.configPath != "/etc/adfilter/adfilter.yaml" || o.log.url != "off" {
		t.Errorf("Corefile.static: %+v", o)
	}
}
