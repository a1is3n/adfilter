package krb

import (
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

const (
	realm = "EXAMPLE.INTERNAL"
	spn   = "HTTP/filtre.example.internal"
)

// serviceKeytab HTTP SPN'i ve servis hesabı için AES ve RC4 anahtarları içerir.
func serviceKeytab(t *testing.T, password string) *keytab.Keytab {
	t.Helper()
	kt := keytab.New()
	now := time.Now()
	for _, p := range []string{spn, "svc_adfilter"} {
		for _, et := range []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC} {
			if err := kt.AddEntry(p, realm, password, now, 2, et); err != nil {
				t.Fatal(err)
			}
		}
	}
	return kt
}

func writeKeytab(t *testing.T, kt *keytab.Keytab) string {
	t.Helper()
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "test.keytab")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadKeytab(t *testing.T) {
	path := writeKeytab(t, serviceKeytab(t, "parola"))
	kt, dropped, err := LoadKeytab(path, realm, spn, "svc_adfilter")
	if err != nil {
		t.Fatal(err)
	}
	if len(kt.Entries) != 4 || len(dropped) != 2 {
		t.Fatalf("AES dışı anahtarlar atılmalı: kalan %d, atılan %v", len(kt.Entries), dropped)
	}
	for _, e := range kt.Entries {
		if e.Key.KeyType == etypeID.RC4_HMAC {
			t.Fatal("RC4 anahtarı kaldı")
		}
	}
	if _, _, err := LoadKeytab(path, realm, "HTTP/baska.example.internal"); err == nil || !strings.Contains(err.Error(), "AES anahtarı yok") {
		t.Errorf("eksik principal: %v", err)
	}
	// Yalnızca RC4 içeren keytab reddedilir.
	rc4 := keytab.New()
	rc4.AddEntry(spn, realm, "parola", time.Now(), 2, etypeID.RC4_HMAC)
	if _, _, err := LoadKeytab(writeKeytab(t, rc4), realm, spn); err == nil {
		t.Error("yalnızca RC4 içeren keytab kabul edilmemeli")
	}
	if _, _, err := LoadKeytab(filepath.Join(t.TempDir(), "yok"), realm); err == nil {
		t.Error("olmayan dosya")
	}
	// init-secrets.sh'in bıraktığı boş yer tutucu açıklayıcı hata verir.
	empty := filepath.Join(t.TempDir(), "bos.keytab")
	os.WriteFile(empty, nil, 0o600)
	if _, _, err := LoadKeytab(empty, realm, spn); err == nil || !strings.Contains(err.Error(), "boş") {
		t.Errorf("boş keytab: %v", err)
	}
}

func TestNewConfig(t *testing.T) {
	c, err := NewConfig(realm, []string{"dc1.example.internal", "10.0.0.11:88"})
	if err != nil {
		t.Fatal(err)
	}
	if c.LibDefaults.DefaultRealm != realm || c.LibDefaults.DNSLookupKDC {
		t.Errorf("libdefaults: %+v", c.LibDefaults)
	}
	_, kdcs, err := c.GetKDCs(realm, true)
	got := map[string]bool{kdcs[1]: true, kdcs[2]: true} // gokrb5 sırayı karıştırır
	if err != nil || len(kdcs) != 2 || !got["dc1.example.internal:88"] || !got["10.0.0.11:88"] {
		t.Errorf("KDC'ler: %v %v", kdcs, err)
	}
	for _, et := range c.LibDefaults.DefaultTktEnctypeIDs {
		if et == etypeID.RC4_HMAC {
			t.Error("RC4 izinli olmamalı")
		}
	}
	if _, err := NewConfig("", nil); err == nil {
		t.Error("boş realm")
	}
}

type ticketOpts struct {
	crealm string
	cname  string
	start  time.Time
	end    time.Time
	key    *keytab.Keytab // bileti şifreleyen anahtar
}

// negotiate KDC olmadan, keytab'daki anahtarla şifrelenmiş bir servis bileti
// ve AP-REQ içeren "Negotiate" başlık değerini üretir.
func negotiate(t *testing.T, o ticketOpts) string {
	t.Helper()
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, o.cname)
	sname, _ := types.ParseSPNString(spn)
	sname.NameType = nametype.KRB_NT_SRV_INST
	tkt, sk, err := messages.NewTicket(cname, o.crealm, sname, realm, asn1.BitString{Bytes: make([]byte, 4), BitLength: 32},
		o.key, etypeID.AES256_CTS_HMAC_SHA1_96, 2, o.start, o.start, o.end, o.end)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := NewConfig(o.crealm, []string{"kdc.invalid"})
	cl := client.NewWithPassword(o.cname, o.crealm, "x", cfg)
	nti, err := spnego.NewNegTokenInitKRB5(cl, tkt, sk)
	if err != nil {
		t.Fatal(err)
	}
	b, err := (&spnego.SPNEGOToken{Init: true, NegTokenInit: nti}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return "Negotiate " + base64.StdEncoding.EncodeToString(b)
}

func authReq(a *Acceptor, header string) (Principal, error) {
	r := httptest.NewRequest("GET", "/api/heartbeat", nil)
	if header != "" {
		r.Header.Set("Authorization", header)
	}
	return a.Authenticate(r, netip.MustParseAddr("10.0.0.5"))
}

func reason(err error) string {
	var ae *AuthError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return ""
}

func TestAcceptor(t *testing.T) {
	kt := serviceKeytab(t, "dogru-parola")
	a := NewAcceptor(kt, spn, realm, 0)
	now := time.Now()
	ok := ticketOpts{crealm: realm, cname: "ahmet", start: now.Add(-time.Minute), end: now.Add(10 * time.Hour), key: kt}

	h := negotiate(t, ok)
	p, err := authReq(a, h)
	if err != nil || p.User != "ahmet" || p.Realm != realm || p.Machine() {
		t.Fatalf("geçerli bilet: %+v %v", p, err)
	}
	// Aynı token ikinci kez: replay.
	if _, err := authReq(a, h); reason(err) != "replay" {
		t.Errorf("replay: %v", err)
	}

	m := ok
	m.cname = "PC01$"
	if p, err := authReq(a, negotiate(t, m)); err != nil || !p.Machine() {
		t.Errorf("makine hesabı tanınmalı: %+v %v", p, err)
	}

	cases := []struct {
		name   string
		header string
		reason string
	}{
		{"yanlış anahtar", negotiate(t, ticketOpts{crealm: realm, cname: "ahmet", start: ok.start, end: ok.end,
			key: serviceKeytab(t, "baska-parola")}), "decrypt"},
		{"süresi dolmuş", negotiate(t, ticketOpts{crealm: realm, cname: "ahmet", start: now.Add(-20 * time.Hour),
			end: now.Add(-10 * time.Hour), key: kt}), "expired"},
		{"başka realm", negotiate(t, ticketOpts{crealm: "BASKA.TC", cname: "ahmet", start: ok.start, end: ok.end, key: kt}), "realm"},
		{"base64 değil", "Negotiate %%%", "malformed"},
		{"çöp", "Negotiate " + base64.StdEncoding.EncodeToString([]byte("merhaba")), "not_kerberos"},
		{"yalnızca NTLM", ntlmOnly(t), "not_kerberos"},
	}
	for _, c := range cases {
		if _, err := authReq(a, c.header); reason(err) != c.reason {
			t.Errorf("%s: beklenen %s, gelen %v", c.name, c.reason, err)
		}
	}

	for _, h := range []string{"", "Basic YWxpOng==", "Bearer x"} {
		if _, err := authReq(a, h); !errors.Is(err, ErrNoToken) {
			t.Errorf("%q: ErrNoToken bekleniyordu, gelen %v", h, err)
		}
	}
}

func ntlmOnly(t *testing.T) string {
	t.Helper()
	st := spnego.SPNEGOToken{Init: true, NegTokenInit: spnego.NegTokenInit{
		MechTypes:      []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}},
		MechTokenBytes: []byte("NTLMSSP\x00\x01\x00\x00\x00"),
	}}
	b, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return "Negotiate " + base64.StdEncoding.EncodeToString(b)
}
