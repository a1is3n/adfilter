// Package ratelimit IP başına token bucket hız sınırlayıcısıdır (heartbeat,
// engelleme sayfası).
package ratelimit

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limiter IP başına token bucket'tır.
type Limiter struct {
	rate  rate.Limit
	burst int
	idle  time.Duration // bu kadar kullanılmayan ve dolu olan kayıtlar silinir

	mu sync.Mutex
	m  map[netip.Addr]*ipLimit
}

type ipLimit struct {
	l    *rate.Limiter
	last time.Time
}

// New, window içinde IP başına en fazla n olaya izin veren bir sınırlayıcı döner.
func New(n int, window time.Duration) *Limiter {
	return &Limiter{rate: rate.Limit(float64(n) / window.Seconds()), burst: n, idle: window,
		m: map[netip.Addr]*ipLimit{}}
}

func (l *Limiter) get(ip netip.Addr, now time.Time) *ipLimit {
	e := l.m[ip]
	if e == nil {
		e = &ipLimit{l: rate.NewLimiter(l.rate, l.burst)}
		l.m[ip] = e
	}
	e.last = now
	return e
}

// Allow bir olay harcar; sınır aşıldıysa false döner.
func (l *Limiter) Allow(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.get(ip, now).l.AllowN(now, 1)
}

// Exhausted IP'nin hakkı kalmadıysa true döner (hak harcamaz).
func (l *Limiter) Exhausted(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[ip]
	return e != nil && e.l.TokensAt(now) < 1
}

// RetryAfter bir sonraki hakka kadar geçecek süredir.
func (l *Limiter) RetryAfter() time.Duration {
	return time.Duration(float64(time.Second) / float64(l.rate))
}

// GC uzun süredir kullanılmayan kayıtları siler.
func (l *Limiter) GC(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, e := range l.m {
		if now.Sub(e.last) > l.idle && e.l.TokensAt(now) >= float64(l.burst) {
			delete(l.m, ip)
		}
	}
}

// Size izlenen IP sayısıdır.
func (l *Limiter) Size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}
