package addir

import (
	"crypto"
	"crypto/md5" //nolint:gosec // RFC 4121: kanal bağlama özeti MD5 ile hesaplanır
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3/gssapi"
	"github.com/jcmturner/gokrb5/v8/client"
	krbcrypto "github.com/jcmturner/gokrb5/v8/crypto"
	gss "github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// gssClient, go-ldap'ın GSSAPIClient arayüzünü TLS kanal bağlamasıyla
// (RFC 5929 tls-server-end-point) uygular. Samba 4.20+ "ldap server require
// strong auth = yes" varsayılanıyla LDAPS üzerindeki SASL bind'larında kanal
// bağlaması ister; go-ldap'ın kendi istemcisi bunu göndermediğinden bind
// "80090346" (SEC_E_BAD_BINDINGS) ile reddedilir. Düz LDAP (389) üzerinde ise
// imzalama/şifreleme katmanı gerekir; go-ldap bunu desteklemediği için
// bağlantı her zaman LDAPS ile kurulur.
type gssClient struct {
	cl       *client.Client
	bindings []byte // MD5(gss_channel_bindings_struct); nil => bağlama yok
	ekey     types.EncryptionKey
	subkey   types.EncryptionKey
}

// channelBindings sunucu sertifikasından RFC 5929 tls-server-end-point
// değerini ve RFC 4121 4.1.1.2'deki MD5 özetini hesaplar.
func channelBindings(cert *x509.Certificate) []byte {
	var h crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h = crypto.SHA512
	default: // MD5/SHA-1 ve SHA-256 => SHA-256
		h = crypto.SHA256
	}
	var sum []byte
	switch h {
	case crypto.SHA384:
		s := sha512.Sum384(cert.Raw)
		sum = s[:]
	case crypto.SHA512:
		s := sha512.Sum512(cert.Raw)
		sum = s[:]
	default:
		s := sha256.Sum256(cert.Raw)
		sum = s[:]
	}
	app := append([]byte("tls-server-end-point:"), sum...)
	// gss_channel_bindings_struct: başlatıcı/kabul eden adres tipleri ve
	// uzunlukları sıfır, ardından uygulama verisinin uzunluğu ve kendisi.
	buf := make([]byte, 20, 20+len(app))
	binary.LittleEndian.PutUint32(buf[16:], uint32(len(app)))
	buf = append(buf, app...)
	m := md5.Sum(buf) //nolint:gosec
	return m[:]
}

func (c *gssClient) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, nil)
}

func (c *gssClient) InitSecContextWithOptions(target string, input []byte, apOptions []int) ([]byte, bool, error) {
	if input == nil {
		tkt, ekey, err := c.cl.GetServiceTicket(target)
		if err != nil {
			return nil, false, err
		}
		c.ekey = ekey
		auth, err := types.NewAuthenticator(c.cl.Credentials.Domain(), c.cl.Credentials.CName())
		if err != nil {
			return nil, false, err
		}
		// RFC 4121 4.1.1: Lgth(4) | Bnd(16) | Flags(4)
		ck := make([]byte, 24)
		binary.LittleEndian.PutUint32(ck[0:4], 16)
		copy(ck[4:20], c.bindings)
		var f uint32
		for _, fl := range []int{gss.ContextFlagInteg, gss.ContextFlagConf, gss.ContextFlagMutual} {
			f |= uint32(fl)
		}
		binary.LittleEndian.PutUint32(ck[20:24], f)
		auth.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: ck}

		tok, err := spnego.NewKRB5TokenAPREQ(c.cl, tkt, ekey, nil, nil)
		if err != nil {
			return nil, false, err
		}
		if tok.APReq, err = messages.NewAPReq(tkt, ekey, auth); err != nil {
			return nil, false, err
		}
		types.SetFlag(&tok.APReq.APOptions, flags.APOptionMutualRequired)
		for _, o := range apOptions {
			types.SetFlag(&tok.APReq.APOptions, o)
		}
		out, err := tok.Marshal()
		return out, true, err
	}

	var tok spnego.KRB5Token
	if err := tok.Unmarshal(input); err != nil {
		return nil, false, err
	}
	if tok.IsKRBError() {
		return nil, false, tok.KRBError
	}
	if !tok.IsAPRep() {
		return nil, false, errors.New("GSSAPI: beklenmeyen token")
	}
	enc, err := krbcrypto.DecryptEncPart(tok.APRep.EncPart, c.ekey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, false, err
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(enc); err != nil {
		return nil, false, err
	}
	c.subkey = part.Subkey
	return []byte{}, false, nil
}

// NegotiateSaslAuth RFC 4752 3.1'in son adımıdır: güvenlik katmanı seçilmez
// (bağlantı zaten TLS ile korunur).
func (c *gssClient) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	var tok gss.WrapToken
	if err := gssapi.UnmarshalWrapToken(&tok, input, true); err != nil {
		return nil, err
	}
	key, fl := c.ekey, byte(0)
	if tok.Flags&0b100 != 0 { // sunucu alt anahtarı (acceptor subkey)
		key, fl = c.subkey, 0b100
	}
	if _, err := tok.Verify(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		return nil, err
	}
	if len(tok.Payload) != 4 {
		return nil, fmt.Errorf("GSSAPI: sunucunun son SASL token'ı hatalı")
	}
	et, err := krbcrypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	out := gss.WrapToken{Flags: fl, EC: uint16(et.GetHMACBitLength() / 8), SndSeqNum: 1,
		Payload: append([]byte{0, 0, 0, 0}, authzid...)}
	if err := out.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}
	return out.Marshal()
}

func (c *gssClient) DeleteSecContext() error {
	c.ekey, c.subkey = types.EncryptionKey{}, types.EncryptionKey{}
	return nil
}
