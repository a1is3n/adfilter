// Package stream, kontrol düzleminden DNS düğümlerine durum aktaran gRPC
// sunucusunu (StateService) ve düğüm düzlemi HTTP uçlarını içerir.
package stream

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/a1is3n/adfilter/internal/state"
)

// PostgreSQL bildirim kanalları. Bildirimler veritabanı üzerinden gittiği için
// ileride ikinci bir API örneği eklendiğinde her örneğin akışları da haberdar olur.
const (
	chanState  = "adfilter_state"  // bump_state() tarafından, yük: sürüm
	chanTouch  = "adfilter_touch"  // oturum last_seen toplu güncellemeleri, yük: JSON
	chanRevoke = "adfilter_revoke" // iptal edilen düğüm token'ı, yük: token id
)

// sub, bir Watch akışının hub aboneliğidir.
type sub struct {
	tokenID int32
	notify  chan struct{} // sürüm değişti (birleştirilir)
	touches chan []state.Touch
	kick    chan struct{} // token iptal edildi
	drop    chan struct{} // veritabanı erişilemez; akış kapatılır (Server.Degraded)
	// touch kanalı dolduğunda true; akış tüm oturumların last_seen'ini yeniden gönderir.
	mu          sync.Mutex
	touchResync bool
}

func (s *sub) signal() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// Hub PostgreSQL bildirimlerini dinler ve abonelere dağıtır.
type Hub struct {
	pool *pgxpool.Pool
	log  *slog.Logger

	mu   sync.Mutex
	subs map[*sub]struct{}

	listening chan struct{} // ilk LISTEN başarılı olunca kapanır
	once      sync.Once
}

// NewHub hub oluşturur; Run ile çalıştırılmalıdır.
func NewHub(pool *pgxpool.Pool, log *slog.Logger) *Hub {
	return &Hub{pool: pool, log: log, subs: map[*sub]struct{}{}, listening: make(chan struct{})}
}

// Listening ilk LISTEN kurulduğunda kapanan bir kanal döner.
func (h *Hub) Listening() <-chan struct{} { return h.listening }

func (h *Hub) subscribe(tokenID int32) *sub {
	s := &sub{tokenID: tokenID, notify: make(chan struct{}, 1), touches: make(chan []state.Touch, 16),
		kick: make(chan struct{}, 1), drop: make(chan struct{}, 1)}
	h.mu.Lock()
	h.subs[s] = struct{}{}
	h.mu.Unlock()
	return s
}

func (h *Hub) unsubscribe(s *sub) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

// Connected bağlı akış sayısını token ID'sine göre döner.
func (h *Hub) Connected() map[int32]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[int32]int{}
	for s := range h.subs {
		out[s.tokenID]++
	}
	return out
}

func (h *Hub) each(fn func(s *sub)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		fn(s)
	}
}

// DropAll açık tüm akışlara kapanma sinyali verir (veritabanı erişilemez;
// bkz. Server.Degraded). Yalnızca bu API örneğinin akışlarını kapsar.
func (h *Hub) DropAll() {
	h.each(func(s *sub) {
		select {
		case s.drop <- struct{}{}:
		default:
		}
	})
}

// Run ctx iptal edilene kadar bildirimleri dinler; bağlantı koparsa yeniden
// bağlanır (1 sn'den 30 sn'ye artan bekleme; uzun kesintide her saniye
// loglanmaz) ve kaçırılmış olabilecek değişiklikler için tüm akışları uyarır.
func (h *Hub) Run(ctx context.Context) {
	wait := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := h.listen(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		h.log.Warn("bildirim dinleyicisi koptu, yeniden bağlanılıyor", "err", err, "retry", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
	}
}

func (h *Hub) listen(ctx context.Context) error {
	conn, err := h.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// LISTEN oturuma bağlıdır; bağlantı havuza bozuk hâlde dönmesin diye kapatılır.
	defer func() { conn.Conn().Close(context.Background()); conn.Release() }()
	for _, ch := range []string{chanState, chanTouch, chanRevoke} {
		if _, err := conn.Exec(ctx, "LISTEN "+ch); err != nil {
			return err
		}
	}
	h.once.Do(func() { close(h.listening) })
	// Yeniden bağlanmada aradaki bildirimler kaçmış olabilir.
	h.each(func(s *sub) { s.signal() })

	for {
		n, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			return err
		}
		switch n.Channel {
		case chanState:
			h.each(func(s *sub) { s.signal() })
		case chanTouch:
			var ts []state.Touch
			if err := json.Unmarshal([]byte(n.Payload), &ts); err != nil {
				h.log.Warn("bozuk touch bildirimi", "err", err)
				continue
			}
			h.each(func(s *sub) {
				select {
				case s.touches <- ts:
				default:
					s.mu.Lock()
					s.touchResync = true
					s.mu.Unlock()
					s.signal()
				}
			})
		case chanRevoke:
			id, _ := strconv.Atoi(n.Payload)
			h.each(func(s *sub) {
				if s.tokenID == int32(id) {
					select {
					case s.kick <- struct{}{}:
					default:
					}
				}
			})
		}
	}
}

// maxNotifyPayload PostgreSQL'in 8000 baytlık NOTIFY sınırının altında kalır.
const maxNotifyPayload = 7000

// PublishTouches last_seen güncellemelerini tüm API örneklerinin akışlarına
// yayar. Veritabanına yazma çağıranın (store.TouchSessions) işidir.
func (h *Hub) PublishTouches(ctx context.Context, ts []state.Touch) error {
	for len(ts) > 0 {
		n := len(ts)
		var payload []byte
		for {
			p, err := json.Marshal(ts[:n])
			if err != nil {
				return err
			}
			if len(p) <= maxNotifyPayload || n == 1 {
				payload = p
				break
			}
			n /= 2
		}
		if _, err := h.pool.Exec(ctx, "SELECT pg_notify($1, $2)", chanTouch, string(payload)); err != nil {
			return err
		}
		ts = ts[n:]
	}
	return nil
}

// NotifyRevoked iptal edilen token'ın açık akışlarını tüm API örneklerinde kapatır.
func (h *Hub) NotifyRevoked(ctx context.Context, tokenID int32) error {
	_, err := h.pool.Exec(ctx, "SELECT pg_notify($1, $2)", chanRevoke, strconv.Itoa(int(tokenID)))
	return err
}
