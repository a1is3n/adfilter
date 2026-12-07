// node --test (Node 24 tipleri kendisi ayıklar); make test-web.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { LogRow } from "./api";
import { keyed, liveSince, liveStart, mergeLive } from "./livelog.ts";

const T0 = Date.parse("2026-10-20T08:00:00Z");
const row = (sec: number, o: Partial<LogRow> = {}): LogRow =>
  ({
    ts: new Date(T0 + sec * 1000).toISOString(),
    node: "dns1",
    client_ip: "10.1.2.3",
    username: "",
    grp: "",
    qname: "a.example",
    qtype: "A",
    action: "allow",
    reason: "default",
    match_kind: "",
    matched: "",
    cname: "",
    upstream: "",
    category: "",
    rule_id: 0,
    list_entry: 0,
    policy_id: 1,
    rcode: "NOERROR",
    latency_ms: 1,
    ...o,
  }) as LogRow;

// Sunucu: since'ten sonraki satırlar, en yeni üstte.
const serve = (all: LogRow[], since: number) =>
  all.filter((r) => Date.parse(r.ts) >= since).sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));

test("anahtarlar benzersiz, birebir aynı satırlar da", () => {
  const ks = keyed([row(1), row(1), row(1)]).map((r) => r._k);
  assert.equal(new Set(ks).size, 3);
});

test("örtüşen yoklamalar tekrar eklemez, gerçek tekrarları korur", () => {
  const all = [row(1), row(1), row(2, { qname: "b.example" })];
  let s = liveStart(T0);
  s = mergeLive(s, serve(all, liveSince(s)), liveSince(s), 100);
  assert.equal(s.rows.length, 3);
  // Aynı pencere tekrar istenir: değişiklik yok.
  for (let i = 0; i < 3; i++) s = mergeLive(s, serve(all, liveSince(s)), liveSince(s), 100);
  assert.equal(s.rows.length, 3);
  // Üçüncü bir aynı sorgu gelir: eklenir.
  all.push(row(1));
  s = mergeLive(s, serve(all, liveSince(s)), liveSince(s), 100);
  assert.equal(s.rows.filter((r) => r.qname === "a.example").length, 3);
  assert.equal(new Set(s.rows.map((r) => r._k)).size, s.rows.length);
});

test("diğer düğümün geç gelen eski satırı gösterilir ve sıraya girer", () => {
  const all = [row(10, { qname: "yeni.example" })];
  let s = liveStart(T0);
  s = mergeLive(s, serve(all, liveSince(s)), liveSince(s), 100);
  all.push(row(7, { node: "dns2", qname: "gec.example" })); // en yeniden 3 sn eski
  s = mergeLive(s, serve(all, liveSince(s)), liveSince(s), 100);
  assert.deepEqual(
    s.rows.map((r) => r.qname),
    ["yeni.example", "gec.example"],
  );
});

test("satır sayısı sınırda kalır, küçük sınır tekrara yol açmaz", () => {
  const all: LogRow[] = [];
  let s = liveStart(T0);
  for (let sec = 0; sec < 120; sec++) {
    // Her saniye 20 sorgu, yarısı aynı anahtarlı tekrar.
    for (let i = 0; i < 10; i++) all.push(row(sec, { qname: `q${i}.example` }), row(sec, { qname: `q${i}.example` }));
    s = mergeLive(s, serve(all, liveSince(s)), liveSince(s), 60);
    assert.ok(s.rows.length <= 60);
  }
  assert.equal(s.rows.length, 60);
  assert.equal(new Set(s.rows.map((r) => r._k)).size, 60);
  // Gösterilen 60 satır son 3 sn: her biri iki kez, tekrar fazlası yok.
  const c = new Map<string, number>();
  for (const r of s.rows) c.set(r.ts + r.qname, (c.get(r.ts + r.qname) ?? 0) + 1);
  assert.ok([...c.values()].every((n) => n === 2));
  // Pencere since'e göre budanır.
  assert.ok(s.recent.length <= 20 * 7);
});
