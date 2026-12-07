// Package testad, test/samba konteynerindeki Samba AD DC'ye karşı çalışan
// entegrasyon testleri içindir. ADFILTER_TEST_AD_DIR (konteynerin /out
// dizini: keytab, CA ve env dosyası) tanımlı değilse test atlanır; make test
// bu değişkeni ayarlar.
package testad

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"

	"github.com/a1is3n/adfilter/internal/krb"
)

// EnvDir test DC çıktılarının bulunduğu dizini tutan değişkendir.
const EnvDir = "ADFILTER_TEST_AD_DIR"

// AD test DC'sinin bilgileridir.
type AD struct {
	Realm      string
	BaseDN     string
	DCFQDN     string
	FilterFQDN string
	Password   string            // test kullanıcılarının (ve PC01$) parolası
	SID        map[string]string // ahmet, veli, muhasebe, yazilim, teknik, duyurular, dnsfilter-admins/-viewers/-logviewers
	Keytab     string            // HTTP/<filtre> ve svc_adfilter
	CAFile     string            // DC'nin LDAPS sertifikasını imzalayan iç CA
}

// SPN filtrenin HTTP servis adıdır.
func (a *AD) SPN() string { return "HTTP/" + a.FilterFQDN }

// Get test DC'sinin bilgilerini döner veya testi atlar.
func Get(t testing.TB) *AD {
	t.Helper()
	dir := os.Getenv(EnvDir)
	if dir == "" {
		t.Skipf("%s tanımlı değil; Samba AD testleri atlandı (make test kullanın)", EnvDir)
	}
	f, err := os.Open(filepath.Join(dir, "env"))
	if err != nil {
		t.Fatalf("test DC'si hazır değil: %v", err)
	}
	defer f.Close()
	v := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, val, ok := strings.Cut(sc.Text(), "="); ok {
			v[k] = val
		}
	}
	a := &AD{Realm: v["REALM"], BaseDN: v["BASE_DN"], DCFQDN: v["DC_FQDN"], FilterFQDN: v["FILTER_FQDN"],
		Password: v["PASSWORD"], SID: map[string]string{}, Keytab: filepath.Join(dir, "adfilter.keytab"),
		CAFile: filepath.Join(dir, "ca.pem")}
	for k, val := range v {
		if name, ok := strings.CutPrefix(k, "SID_"); ok {
			a.SID[strings.ToLower(name)] = val
		}
	}
	return a
}

// KrbConfig DC'yi KDC olarak kullanan istemci yapılandırmasıdır.
func (a *AD) KrbConfig(t testing.TB) *config.Config {
	t.Helper()
	c, err := krb.NewConfig(a.Realm, []string{a.DCFQDN})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Login kullanıcı parolasıyla oturum açmış bir Kerberos istemcisi döner
// (kullanıcının Windows oturumundaki biletin karşılığı).
func (a *AD) Login(t testing.TB, user string) *client.Client {
	t.Helper()
	cl := client.NewWithPassword(user, a.Realm, a.Password, a.KrbConfig(t), client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		t.Fatalf("%s için Kerberos oturumu açılamadı: %v", user, err)
	}
	t.Cleanup(cl.Destroy)
	return cl
}
