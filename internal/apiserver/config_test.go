package apiserver

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigKerberos(t *testing.T) {
	t.Setenv("ADFILTER_DATABASE_URL", "postgres://x")
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "api.yaml")
		os.WriteFile(p, []byte("tls: {dev_self_signed: true}\n"+s), 0o600)
		return p
	}
	c, err := LoadConfig(write(""))
	if err != nil || c.HeartbeatEnabled() {
		t.Fatalf("Kerberos'suz yapılandırma: %v", err)
	}

	_, err = LoadConfig(write("kerberos: {keytab_file: /k}\n"))
	if err == nil || !strings.Contains(err.Error(), "kerberos.realm") || !strings.Contains(err.Error(), "ldap.url") {
		t.Errorf("eksik alanlar: %v", err)
	}

	t.Setenv("ADFILTER_KEYTAB_FILE", "/run/secrets/keytab")
	t.Setenv("ADFILTER_KRB5_REALM", "example.internal")
	t.Setenv("ADFILTER_SPN", "HTTP/filtre.example.internal")
	t.Setenv("ADFILTER_SERVICE_ACCOUNT", "svc_adfilter")
	t.Setenv("ADFILTER_LDAP_URL", "ldaps://dc1.example.internal")
	c, err = LoadConfig(write(""))
	if err != nil {
		t.Fatal(err)
	}
	if !c.HeartbeatEnabled() || c.Kerberos.Realm != "EXAMPLE.INTERNAL" || c.LDAP.BaseDN != "DC=example,DC=internal" {
		t.Errorf("ortam değişkenleri: %+v %+v", c.Kerberos, c.LDAP)
	}

	t.Setenv("ADFILTER_SPN", "filtre.example.internal")
	if _, err := LoadConfig(write("")); err == nil || !strings.Contains(err.Error(), "HTTP/") {
		t.Errorf("SPN biçimi: %v", err)
	}
	t.Setenv("ADFILTER_SPN", "HTTP/filtre.example.internal")
	if _, err := LoadConfig(write("heartbeat: {trusted_proxies: [10.0.0.1, bozuk]}\n")); err == nil {
		t.Error("geçersiz proxy kabul edildi")
	}
	c, err = LoadConfig(write("ldap: {base_dn: 'OU=Firma,DC=example,DC=internal'}\nheartbeat: {trusted_proxies: [10.0.0.0/24]}\n"))
	if err != nil || c.LDAP.BaseDN != "OU=Firma,DC=example,DC=internal" {
		t.Errorf("base_dn: %v %+v", err, c.LDAP)
	}
}

func TestLoadConfigClickHouseAndPermissions(t *testing.T) {
	t.Setenv("ADFILTER_DATABASE_URL", "postgres://x")
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	cfg := write("api.yaml", "tls: {dev_self_signed: true}\n")
	c, err := LoadConfig(cfg)
	if err != nil || c.ClickHouse.URL != "" {
		t.Fatalf("ClickHouse'suz: %v %+v", err, c.ClickHouse)
	}

	t.Setenv("ADFILTER_CLICKHOUSE_URL", "https://clickhouse:9443")
	if _, err := LoadConfig(cfg); err == nil || !strings.Contains(err.Error(), "parola") {
		t.Errorf("parolasız: %v", err)
	}
	t.Setenv("ADFILTER_CLICKHOUSE_PASSWORD_FILE", write("chpw", "gizli\n"))
	t.Setenv("ADFILTER_CLICKHOUSE_CA_FILE", "/ca.pem")
	t.Setenv("ADFILTER_ADMIN_TOKEN", "test-admin-token-0123456789abcdef")
	t.Setenv("ADFILTER_ADMIN_TOKEN_PERMISSIONS", "manage, logs")
	c, err = LoadConfig(write("api2.yaml", "tls: {dev_self_signed: true}\nadmin_tokens:\n"+
		"  - {name: denetci, token_file: "+write("tok", "denetci-token-0123456789abcdef")+", permissions: [logs]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ch := c.ClickHouse
	if ch.URL != "https://clickhouse:9443" || ch.User != "adfilter_api" || ch.Password != "gizli" || ch.CAFile != "/ca.pem" ||
		ch.Timeout != time.Minute || ch.RetentionCheck != time.Minute {
		t.Errorf("clickhouse: %+v", ch)
	}
	if len(c.Admins) != 2 || !slices.Equal(c.Admins[0].Permissions, []string{"logs"}) ||
		!slices.Equal(c.Admins[1].Permissions, []string{"manage", "logs"}) {
		t.Errorf("token'lar: %+v", c.Admins)
	}
}

// deploy/api.yaml compose ortam değişkenleriyle yüklenebilmeli.
func TestDeployAPIConfig(t *testing.T) {
	dir := t.TempDir()
	secret := func(name string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("deger-0123456789abcdefghijkl\n"), 0o600)
		return p
	}
	t.Setenv("ADFILTER_DATABASE_URL_FILE", secret("db"))
	t.Setenv("ADFILTER_ADMIN_TOKEN_FILE", secret("admin"))
	t.Setenv("ADFILTER_KEYTAB_FILE", "/run/secrets/keytab")
	t.Setenv("ADFILTER_KRB5_REALM", "EXAMPLE.INTERNAL")
	t.Setenv("ADFILTER_SPN", "HTTP/filtre.example.internal")
	t.Setenv("ADFILTER_SERVICE_ACCOUNT", "svc_adfilter")
	t.Setenv("ADFILTER_LDAP_URL", "ldaps://dc1.example.internal")
	t.Setenv("ADFILTER_CLICKHOUSE_URL", "https://clickhouse:9443")
	t.Setenv("ADFILTER_CLICKHOUSE_PASSWORD_FILE", secret("ch"))
	c, err := LoadConfig("../../deploy/api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.ClickHouse.User != "adfilter_api" || c.LDAP.URL != "ldaps://dc1.example.internal" || len(c.Admins) != 1 {
		t.Errorf("%+v", c)
	}
	w := c.Web
	if w.SessionTTL != 8*time.Hour || w.IdleTimeout != 30*time.Minute || w.MaxLoginFailures != 5 || w.MaxIPLoginFailures != 20 ||
		w.LoginFailureWindow != 15*time.Minute || w.AssumedLockoutThreshold != 3 ||
		!slices.Equal(w.Roles.Admins, []string{"DNSFilter-Admins"}) || !slices.Equal(w.Roles.LogViewers, []string{"DNSFilter-LogViewers"}) {
		t.Errorf("web: %+v", w)
	}
}

// RADIUS oturum API'si: ortam değişkenleri boşsa kapalı (token dosyası
// compose'da hep tanımlı); yalnızca biri verilirse hata.
func TestLoadConfigRadius(t *testing.T) {
	t.Setenv("ADFILTER_DATABASE_URL", "postgres://x")
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	cfg := write("api.yaml", "tls: {dev_self_signed: true}\n")
	tok := write("radius_token", "radius-token-0123456789abcdef\n")
	t.Setenv("ADFILTER_RADIUS_TOKEN_FILE", tok)
	c, err := LoadConfig(cfg)
	if err != nil || len(c.Radius) != 0 {
		t.Fatalf("ayarsız kapalı olmalı: %v %+v", err, c.Radius)
	}
	t.Setenv("ADFILTER_RADIUS_CALLERS", "10.0.0.30")
	if _, err := LoadConfig(cfg); err == nil || !strings.Contains(err.Error(), "birlikte") {
		t.Errorf("yalnızca çağıran: %v", err)
	}
	t.Setenv("ADFILTER_RADIUS_SUBNETS", "10.99.0.0/24, 10.99.1.0/24")
	c, err = LoadConfig(cfg)
	if err != nil || len(c.Radius) != 1 {
		t.Fatalf("açık: %v %+v", err, c.Radius)
	}
	r := c.Radius[0]
	if r.Name != "radius" || r.Token != "radius-token-0123456789abcdef" || len(r.Callers) != 1 || r.Callers[0].String() != "10.0.0.30/32" ||
		len(r.Subnets) != 2 || r.Subnets[1].String() != "10.99.1.0/24" {
		t.Errorf("token: %+v", r)
	}
	t.Setenv("ADFILTER_RADIUS_SUBNETS", "10.99.0.0/33")
	if _, err := LoadConfig(cfg); err == nil {
		t.Error("geçersiz subnet kabul edilmemeli")
	}
	t.Setenv("ADFILTER_RADIUS_SUBNETS", "10.99.0.0/24")
	t.Setenv("ADFILTER_RADIUS_TOKEN_FILE", filepath.Join(dir, "yok"))
	if _, err := LoadConfig(cfg); err == nil {
		t.Error("token dosyası yoksa hata")
	}
}
