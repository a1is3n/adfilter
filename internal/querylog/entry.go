// Package querylog, DNS düğümünün sorgu loglarını bellekte biriktirip
// ClickHouse'a toplu yazar.
//
//   - Log çağrısı DNS cevabını geciktirmez: sınırlı kanala bloklamadan yazar;
//     kuyruk doluysa kayıt düşürülür ve sayılır.
//   - Kayıtlar BatchSize'a ulaşınca veya FlushInterval'da bir gzip'li
//     JSONEachRow gövdesine çevrilip gönderilir.
//   - ClickHouse'a ulaşılamazsa gövdeler disk tamponuna (spool) yazılır ve
//     bağlantı gelince en eskiden başlayarak sırayla gönderilir. Tampon
//     SpoolMax'ı aşarsa en eski gövdeler silinir ve sayılır.
//   - Her gövdenin bir tekilleştirme token'ı vardır; cevap kaybolup yeniden
//     gönderilen gövde ClickHouse'ta iki kez yazılmaz.
package querylog

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/netip"
	"time"

	"github.com/a1is3n/adfilter/internal/domain"
)

// Table logların yazıldığı tablodur.
const Table = "adfilter.dns_log"

// Entry tek bir DNS sorgusunun log kaydıdır.
type Entry struct {
	TS       time.Time
	ClientIP netip.Addr
	// SrcPort ve Proto istemcinin kaynak portu ve taşıma protokolüdür
	// ("udp", "tcp"); NAT arkasındaki istemciyi NAT kaydıyla eşleştirmek için.
	SrcPort  uint16
	Proto    string
	Username string
	Group    string
	QName    string
	QType    string
	Blocked  bool
	// Reason politika kararının adımıdır (locked_network, user, group,
	// network, default) veya muaf domainler için "exempt".
	Reason string
	// MatchKind kararın hangi listeden geldiğidir (whitelist, blacklist,
	// category, canary, exempt; eşleşme yoksa boş). Matched eşleşen liste
	// girdisidir.
	MatchKind string
	Matched   string
	// CNAME, engel upstream cevabındaki bir CNAME hedefinden geldiyse o addır.
	CNAME string
	// Upstream koşullu yönlendirmenin sunucularıdır (match_kind forwarded).
	Upstream string
	// Category engelleyen kategoridir (yalnızca engelde).
	Category string
	// Categories adın (veya üst domainlerinin) bulunduğu tüm kategorilerdir;
	// izinli sorgularda da doludur. Adlar log yazılırken CategoryNames'ten
	// (kümenin kurulduğu indeksin Index.Names'i) çözülür; böylece DNS yolu
	// satır başına dilim ayırmaz.
	Categories    domain.CategorySet
	CategoryNames []string
	RuleID        uint32
	// Selector kuralın eşleşen seçicisidir ("group:IT", "subnet:10.0.0.0/8").
	Selector string
	// ListEntry kararı veren merkezi beyaz/kara liste girdisidir (0 => yok).
	ListEntry uint32
	PolicyID  uint32
	RCode     string
	Latency   time.Duration
}

// row, dns_log tablosunun JSONEachRow biçimidir.
type row struct {
	TS         string   `json:"ts"`
	Node       string   `json:"node"`
	ClientIP   string   `json:"client_ip"`
	SrcPort    uint16   `json:"src_port"`
	Proto      string   `json:"proto,omitempty"`
	Username   string   `json:"username"`
	Group      string   `json:"grp"`
	QName      string   `json:"qname"`
	QType      string   `json:"qtype"`
	Action     string   `json:"action"`
	Reason     string   `json:"reason"`
	MatchKind  string   `json:"match_kind"`
	Matched    string   `json:"matched"`
	CNAME      string   `json:"cname"`
	Upstream   string   `json:"upstream,omitempty"`
	Category   string   `json:"category"`
	Categories []string `json:"categories,omitempty"`
	RuleID     uint32   `json:"rule_id"`
	Selector   string   `json:"selector,omitempty"`
	ListEntry  uint32   `json:"list_entry,omitempty"`
	PolicyID   uint32   `json:"policy_id"`
	RCode      string   `json:"rcode"`
	LatencyMS  uint16   `json:"latency_ms"`
}

// clientIP adresi IPv6 sütunu için yazar (IPv4, ::ffff:a.b.c.d olarak).
func clientIP(a netip.Addr) string {
	if !a.IsValid() {
		return "::"
	}
	if a.Is4() {
		a = netip.AddrFrom16(a.As16())
	}
	return a.String()
}

func latencyMS(d time.Duration) uint16 {
	ms := d.Milliseconds()
	switch {
	case ms < 0:
		return 0
	case ms > 65535:
		return 65535
	}
	return uint16(ms)
}

// encode kayıtları gzip'li JSONEachRow gövdesine çevirir.
func encode(node string, entries []Entry) ([]byte, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	var cats []string // kayıtlar arasında yeniden kullanılır
	for i := range entries {
		e := &entries[i]
		action := "allow"
		if e.Blocked {
			action = "block"
		}
		r := row{
			TS: e.TS.UTC().Format("2006-01-02 15:04:05.000"), Node: node, ClientIP: clientIP(e.ClientIP), SrcPort: e.SrcPort, Proto: e.Proto,
			Username: e.Username, Group: e.Group, QName: e.QName, QType: e.QType, Action: action,
			Reason: e.Reason, MatchKind: e.MatchKind, Matched: e.Matched, CNAME: e.CNAME, Upstream: e.Upstream, Category: e.Category,
			RuleID: e.RuleID, Selector: e.Selector, ListEntry: e.ListEntry, PolicyID: e.PolicyID, RCode: e.RCode, LatencyMS: latencyMS(e.Latency),
		}
		cats = e.Categories.AppendNames(cats[:0], e.CategoryNames)
		r.Categories = cats
		if err := enc.Encode(&r); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
