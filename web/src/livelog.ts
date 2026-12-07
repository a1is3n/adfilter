// Sorgu logu satırlarının istemci tarafı kimliği ve canlı akış birleştirmesi.
// React'e bağımlı değil; node --test ile sınanır (livelog.test.ts).
import type { LogRow } from "./api";

// Satır kimliği: tabloya girerken verilen artan sayı. Loglarda benzersiz bir
// alan yok; aynı ms'de aynı istemciden aynı soru gerçekten iki kez gelebilir
// ve ikisi de ayrı satır olarak gösterilir.
export type Keyed = LogRow & { _k: number };

let seq = 0;
export const keyed = (rows: LogRow[]): Keyed[] => rows.map((r) => ({ ...r, _k: ++seq }));

// Yoklama, görülen en yeni satırın bu kadar gerisinden başlar: iki düğüm
// logları ayrı ayrı (1 sn'de bir) yazar, diğer düğümün daha eski zamanlı
// satırları sonra gelebilir.
export const LIVE_LAG_MS = 5_000;

export interface LiveState {
  rows: Keyed[]; // gösterilen, en yeni üstte, en çok `limit`
  recent: { fp: string; t: number }[]; // tekrar ayıklama penceresi (since sonrası)
  newest: number; // görülen en yeni satırın zamanı (ms)
}

export const liveStart = (now: number): LiveState => ({ rows: [], recent: [], newest: now });

// Sonraki yoklamanın başlangıcı.
export const liveSince = (s: LiveState) => s.newest - LIVE_LAG_MS;

const fp = (r: LogRow) => JSON.stringify(r);

// mergeLive since'ten (dahil) sonraki satırların tamamını içeren bir yanıtı
// duruma ekler. Pencerede önceki yanıtlarla gelen satırlar sayılarak düşülür:
// yanıtta bir satırdan n, pencerede m tane varsa n−m tanesi yenidir. Böylece
// birebir aynı iki gerçek sorgu da kaybolmaz. Pencere gösterilen satırlardan
// bağımsızdır; `limit` küçük olsa da tekrar gelmez.
export function mergeLive(s: LiveState, resp: LogRow[], since: number, limit: number): LiveState {
  const counts = new Map<string, number>();
  const recent = s.recent.filter((x) => x.t >= since);
  for (const x of recent) counts.set(x.fp, (counts.get(x.fp) ?? 0) + 1);
  const fresh: LogRow[] = [];
  let newest = s.newest;
  for (const r of resp) {
    const k = fp(r);
    const n = counts.get(k) ?? 0;
    if (n > 0) {
      counts.set(k, n - 1);
      continue;
    }
    const t = Date.parse(r.ts);
    fresh.push(r);
    recent.push({ fp: k, t });
    if (t > newest) newest = t;
  }
  if (!fresh.length) return { ...s, recent, newest };
  const rows = [...keyed(fresh), ...s.rows].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, limit);
  return { rows, recent, newest };
}
