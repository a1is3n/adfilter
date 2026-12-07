package ratelimit

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := New(3, time.Minute)
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for i := range 3 {
		if !l.Allow(a, now) {
			t.Fatalf("%d. istek izinli olmalı", i+1)
		}
	}
	if l.Allow(a, now) || !l.Exhausted(a, now) {
		t.Fatal("sınır aşıldıktan sonra reddedilmeli")
	}
	if !l.Allow(b, now) || l.Exhausted(b, now) {
		t.Fatal("başka IP etkilenmemeli")
	}
	if l.RetryAfter() <= 0 {
		t.Fatal("RetryAfter pozitif olmalı")
	}
	// Pencere geçince yeniden izin verilir; GC eski kayıtları siler.
	later := now.Add(2 * time.Minute)
	if l.Size() != 2 {
		t.Fatalf("iki IP izlenmeli: %d", l.Size())
	}
	l.GC(later)
	if l.Size() != 0 {
		t.Fatalf("GC süresi dolan kayıtları silmeli: %d", l.Size())
	}
	if !l.Allow(a, later) {
		t.Fatal("pencere geçince izin verilmeli")
	}
}
