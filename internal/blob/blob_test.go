package blob

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
	"time"
)

func TestPutOpenVerify(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ds, err := Canonical(strings.NewReader("# x\nB.example\na.example\n0.0.0.0 b.example\n||c.example^\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ds, ",") != "a.example,b.example,c.example" {
		t.Fatalf("kanonik liste: %v", ds)
	}
	sha, n, err := s.Put(ds)
	if err != nil || n != 3 || !ValidSHA(sha) || !s.Has(sha) {
		t.Fatalf("sha=%s n=%d err=%v", sha, n, err)
	}
	// Aynı içerik aynı özeti verir
	if sha2, _, _ := s.Put([]string{"a.example", "b.example", "c.example"}); sha2 != sha {
		t.Fatal("özet içerikten bağımsız olmamalı")
	}
	rc, err := s.OpenList(sha)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(rc)
	rc.Close()
	if string(body) != "a.example\nb.example\nc.example\n" {
		t.Fatalf("içerik %q", body)
	}

	// Başka depoya doğrulanarak kopyalanır
	f, _ := s.OpenCompressed(sha)
	gz, _ := io.ReadAll(f)
	f.Close()
	dst, _ := New(t.TempDir())
	if err := dst.PutCompressed(sha, bytes.NewReader(gz)); err != nil || !dst.Has(sha) {
		t.Fatalf("kopya: %v", err)
	}

	// Bozuk içerik reddedilir ve yazılmaz
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("evil.example\n"))
	zw.Close()
	other, _ := New(t.TempDir())
	if err := other.PutCompressed(sha, &buf); err == nil || other.Has(sha) {
		t.Fatal("özeti tutmayan içerik reddedilmeli")
	}
	if err := other.PutCompressed("../../etc/passwd", &buf); err == nil {
		t.Fatal("geçersiz özet reddedilmeli")
	}
	if _, err := s.OpenCompressed("../x"); err != ErrNotFound {
		t.Fatal("geçersiz özet ErrNotFound dönmeli")
	}

	// Prune: yeni dosyalar minAge dolmadan silinmez
	sha3, _, _ := s.Put([]string{"z.example"})
	if n, _ := s.Prune(map[string]bool{sha: true}, time.Hour); n != 0 || !s.Has(sha3) {
		t.Fatal("yeni liste minAge dolmadan silinmemeli")
	}
	if n, err := s.Prune(map[string]bool{sha: true}, 0); err != nil || n != 1 || s.Has(sha3) || !s.Has(sha) {
		t.Fatalf("prune n=%d err=%v", n, err)
	}
}
