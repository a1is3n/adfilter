package api

import (
	"testing"
	"time"
)

// Canlı akış audit'i: ileri kayan yoklamalar yazılmaz; daha eskiye uzanan
// istek ve filtre değişikliği her zaman yazılır.
func TestLiveStart(t *testing.T) {
	s := &Server{liveAudit: map[string]liveMark{}}
	f := map[string]string{"live": "1", "user": "ahmet", "from": "x", "limit": "100"}
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if !s.liveStart("denetci", f, t0) {
		t.Fatal("akışın başlangıcı audit'e yazılmalı")
	}
	if s.liveStart("denetci", f, t0.Add(5*time.Second)) || s.liveStart("denetci", f, t0) {
		t.Fatal("ileri kayan yoklama yeniden yazılmamalı")
	}
	if !s.liveStart("denetci", f, t0.AddDate(-1, 0, 0)) {
		t.Fatal("canlı bayrağıyla geçmişe uzanan istek audit'e yazılmalı")
	}
	if s.liveStart("denetci", f, t0.AddDate(-1, 0, 0).Add(time.Minute)) {
		t.Fatal("yazılan aralığın içindeki yoklama yeniden yazılmamalı")
	}
	g := map[string]string{"live": "1", "user": "veli"}
	if !s.liveStart("denetci", g, t0) || !s.liveStart("baskasi", f, t0) {
		t.Fatal("filtre veya kullanıcı değişince yazılmalı")
	}
	// Süre kayan değildir: TTL dolunca kesintisiz akış yeniden yazılır.
	s.liveMu.Lock()
	for k, m := range s.liveAudit {
		m.at = m.at.Add(-liveAuditTTL - time.Second)
		s.liveAudit[k] = m
	}
	s.liveMu.Unlock()
	if !s.liveStart("denetci", g, t0.Add(time.Hour)) {
		t.Fatal("TTL dolunca yeniden yazılmalı")
	}
}

func TestSameRecipients(t *testing.T) {
	if !sameRecipients([]string{"A@example.com", " b@example.com"}, []string{"b@example.com", "a@example.com", ""}) {
		t.Error("sıra ve büyük/küçük harf fark sayılmamalı")
	}
	if sameRecipients([]string{"a@example.com"}, []string{"a@example.com", "c@example.com"}) {
		t.Error("eklenen alıcı fark sayılmalı")
	}
}
