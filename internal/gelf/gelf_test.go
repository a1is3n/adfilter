package gelf

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// listen null baytla ayrılmış GELF mesajlarını kanala yazan bir TCP sunucusudur.
func listen(t *testing.T) (string, <-chan map[string]any) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan map[string]any, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					b, err := r.ReadBytes(0)
					if err != nil {
						return
					}
					var m map[string]any
					if err := json.Unmarshal(b[:len(b)-1], &m); err == nil {
						ch <- m
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), ch
}

func recv(t *testing.T, ch <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("GELF mesajı gelmedi")
		return nil
	}
}

func TestSlogHandler(t *testing.T) {
	addr, ch := listen(t)
	m := NewMetrics("t", "a")
	w := New(Config{Service: "adfilter-api", Host: "api1", Metrics: m})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)

	log := slog.New(NewHandler(slog.NewTextHandler(io.Discard, nil), w))
	w.Configure("", false)
	log.Info("gönderilmez: Graylog kapalı")
	w.Configure(addr, false)
	log.With("component", "web").Warn("başarısız web girişi", "event", "login_failed", "user", "ahmet", "ip", "10.1.2.3:5555", "reason", "parola",
		"node", "dns1", "peer", netip.MustParseAddr("10.0.0.20"), "subnet", netip.MustParsePrefix("10.0.0.0/16"),
		"groups", []string{"a", "b"}, "nilptr", (*netip.Addr)(nil))

	g := recv(t, ch)
	want := map[string]any{"version": "1.1", "host": "api1", "short_message": "başarısız web girişi", "level": float64(LevelWarning),
		"_service": "adfilter-api", "_node": "api1", "_component": "web", "_event": "login_failed", "_user": "ahmet",
		"_source_ip": "10.1.2.3", "_reason": "parola", "_dns_node": "dns1",
		// TextMarshaler/Stringer tırnaksız; dilim JSON olarak.
		"_peer": "10.0.0.20", "_subnet": "10.0.0.0/16", "_groups": `["a","b"]`, "_nilptr": "null"}
	for k, v := range want {
		if g[k] != v {
			t.Errorf("%s = %v, beklenen %v", k, g[k], v)
		}
	}
	// Sayaç yazma döndükten sonra artar; alıcı mesajı ondan önce görebilir.
	for deadline := time.Now().Add(2 * time.Second); testutil.ToFloat64(m.Sent) != 1 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if testutil.ToFloat64(m.Sent) != 1 {
		t.Errorf("sent %v", testutil.ToFloat64(m.Sent))
	}
}

// Graylog'a ulaşılamazken mesajlar beklemeden düşürülür ve sayılır.
func TestUnreachableDrops(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // kapalı port
	m := NewMetrics("t", "b")
	w := New(Config{Service: "adfilter-dns", Metrics: m, QueueSize: 10})
	w.Configure(addr, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	start := time.Now()
	for range 1000 {
		w.Send(Message{Level: LevelInfo, Short: "x"})
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("Send beklememeli: %s", d)
	}
	deadline := time.Now().Add(5 * time.Second)
	for w.Dropped() < 1000 {
		if time.Now().After(deadline) {
			t.Fatalf("düşürülen %d", w.Dropped())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if testutil.ToFloat64(m.Dropped.WithLabelValues("unreachable")) == 0 {
		t.Error("unreachable sayılmalı")
	}

	// Graylog gelince gönderim düzelir (adres değişikliği yeniden bağlanır).
	addr2, ch := listen(t)
	w.Configure(addr2, false)
	time.Sleep(50 * time.Millisecond)
	w.Send(Message{Level: LevelError, Short: "geri geldi", Fields: map[string]any{"event": "emergency_mode"}})
	if g := recv(t, ch); g["_event"] != "emergency_mode" {
		t.Fatalf("mesaj %v", g)
	}
}

// İlk Configure'a kadar mesajlar kuyrukta bekler (adres ayarlardan gelir).
func TestQueuedUntilConfigured(t *testing.T) {
	addr, ch := listen(t)
	w := New(Config{Service: "adfilter-dns", Metrics: NewMetrics("t", "c")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	w.Send(Message{Level: LevelInfo, Short: "açılış"})
	time.Sleep(50 * time.Millisecond)
	w.Configure(addr, false)
	if g := recv(t, ch); g["short_message"] != "açılış" {
		t.Fatalf("%v", g)
	}
}

func TestNormalize(t *testing.T) {
	f := map[string]any{"principal": "veli@EXAMPLE.INTERNAL", "remote_addr": "[2001:db8::1]:443"}
	Normalize(f)
	if f["user"] != "veli@EXAMPLE.INTERNAL" || f["source_ip"] != "2001:db8::1" {
		t.Fatalf("%v", f)
	}
	f = map[string]any{"addr": "dc1.example.internal:636"}
	Normalize(f)
	if _, ok := f["source_ip"]; ok {
		t.Fatalf("ad IP değildir: %v", f)
	}
}
