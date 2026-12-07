// node --test (Node 24 tipleri kendisi ayıklar); make test-web.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Rule, RuleSelector } from "./api";
import { ruleMatches } from "./rulefilter.ts";

const sel = (type: RuleSelector["type"], selector: string, sid = ""): RuleSelector => ({ type, selector, sid });
const rule = (id: number, selectors: RuleSelector[], comment = ""): Rule =>
  ({ id, type: selectors[0].type, selector: selectors[0].selector, sid: "", selectors, policy_id: 1, priority: id, locked: false,
    enabled: true, schedule: null, comment, version: 1 }) as Rule;

const it = rule(17, [sel("group", "Destek"), sel("group", "Destek_Bilgi", "S-1-5-21-1-2-3-1105"), sel("subnet", "10.0.5.0/24")], "Öğrenci ağı mola");
const misafir = rule(4, [sel("subnet", "10.99.0.0/16")], "Misafir ağı");

test("numara: #17 ve 17 tam eşleşir", () => {
  assert.ok(ruleMatches(it, "#17", "Standart"));
  assert.ok(ruleMatches(it, " 17 ", "Standart"));
  assert.ok(!ruleMatches(misafir, "17", "Standart"));
  assert.ok(!ruleMatches(it, "4", "Standart"), "4 yalnızca #4'ü bulur");
  assert.ok(ruleMatches(misafir, "#4", "Standart"));
});

test("metin: seçici, SID, IP, politika, açıklama; büyük/küçük harf ve Türkçe", () => {
  assert.ok(ruleMatches(it, "destek_bilgi", "Standart"));
  assert.ok(ruleMatches(it, "DESTEK_BİLGİ", "Standart"));
  assert.ok(ruleMatches(it, "destek_bılgı", "Standart"));
  assert.ok(ruleMatches(it, "3-1105", "Standart")); // yalnızca rakam numara aramasıdır
  assert.ok(ruleMatches(it, "10.0.5", "Standart"));
  assert.ok(ruleMatches(it, "standart", "Standart"));
  assert.ok(ruleMatches(it, "ÖĞRENCİ", "Standart"));
  assert.ok(ruleMatches(misafir, "MİSAFİR", "Kısıtlı"));
  assert.ok(ruleMatches(misafir, "kısıtlı", "Kısıtlı"));
  assert.ok(!ruleMatches(misafir, "muhasebe", "Kısıtlı"));
});

test("birden çok kelimenin hepsi geçmeli; boş arama hepsini döner", () => {
  assert.ok(ruleMatches(it, "destek standart", "Standart"));
  assert.ok(!ruleMatches(it, "destek kısıtlı", "Standart"));
  assert.ok(ruleMatches(misafir, "  ", "Kısıtlı"));
});
