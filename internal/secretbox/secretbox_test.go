package secretbox

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s1, _ := b.Seal("Gizli-Parola-1")
	s2, _ := b.Seal("Gizli-Parola-1")
	if s1 == s2 || strings.Contains(s1, "Gizli") || !strings.HasPrefix(s1, "v1:"+b.KeyID()+":") {
		t.Fatalf("şifreli: %s %s", s1, s2)
	}
	if p, err := b.Open(s1); err != nil || p != "Gizli-Parola-1" {
		t.Fatalf("%q %v", p, err)
	}
	other, _ := New(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open(s1); !errors.Is(err, ErrWrongKey) {
		t.Errorf("yanlış anahtar: %v", err)
	}
	bad := s1[:len(s1)-4] + "AAAA"
	if _, err := b.Open(bad); err == nil {
		t.Error("bozuk değer reddedilmeli")
	}
	if _, err := New([]byte("kisa")); err == nil {
		t.Error("kısa anahtar reddedilmeli")
	}
}

func TestLoadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))+"\n"), 0o600)
	if _, err := LoadFile(p); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte("düz-metin"), 0o600)
	if _, err := LoadFile(p); err == nil {
		t.Error("geçersiz dosya reddedilmeli")
	}
}
