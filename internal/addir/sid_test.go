package addir

import (
	"bytes"
	"testing"
)

func TestSIDRoundTrip(t *testing.T) {
	// S-1-5-21-1-2-3-1104 (ikili: sürüm, alt yetki sayısı, 48 bit big-endian yetki, 32 bit little-endian alt yetkiler)
	raw := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0,
		3, 0, 0, 0, 0x50, 0x04, 0, 0}
	s, err := DecodeSID(raw)
	if err != nil || s != "S-1-5-21-1-2-3-1104" {
		t.Fatalf("DecodeSID: %q %v", s, err)
	}
	b, err := EncodeSID("s-1-5-21-1-2-3-1104")
	if err != nil || !bytes.Equal(b, raw) {
		t.Fatalf("EncodeSID: %x %v", b, err)
	}
	for _, s := range []string{"S-1-5-32-545", "S-1-1-0", "S-1-5-21-1-2-3-513"} {
		b, err := EncodeSID(s)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := DecodeSID(b); got != s {
			t.Errorf("%s -> %s", s, got)
		}
	}
	for _, bad := range []string{"", "S-1", "S-2-5-1", "S-1-x-1", "S-1-5-99999999999"} {
		if _, err := EncodeSID(bad); err == nil {
			t.Errorf("EncodeSID(%q) hata vermeli", bad)
		}
	}
	for _, bad := range [][]byte{nil, {1, 1, 0, 0, 0, 0, 0, 5}, {2, 0, 0, 0, 0, 0, 0, 5}} {
		if _, err := DecodeSID(bad); err == nil {
			t.Errorf("DecodeSID(%x) hata vermeli", bad)
		}
	}
	if escapeBytes([]byte{0x01, 0xab}) != `\01\ab` {
		t.Error("escapeBytes")
	}
}

func TestNewValidation(t *testing.T) {
	for _, u := range []string{"ldaps://10.0.0.10", "http://dc1.example.internal", "ldaps://", "::"} {
		if _, err := New(Config{URL: u, BaseDN: "DC=x", Krb: nil}); err == nil {
			t.Errorf("%q kabul edilmemeli", u)
		}
	}
}
