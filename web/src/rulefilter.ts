// Kurallar listesindeki arama. React'e bağımlı değil; node --test ile sınanır
// (rulefilter.test.ts).
import type { Rule } from "./api";

// ruleMatches kuralın aramaya uyup uymadığını döner. "#12" veya "12" kural
// numarasıdır (yalnızca rakam: tam eşleşme); diğer metin seçicilerde
// (ad, SID, IP/subnet), politika adında ve açıklamada büyük/küçük harf
// duyarsız aranır; ı ile i aynı sayılır ("it" IT'yi, "misafir" MİSAFİR'i
// bulur). Boşlukla ayrılan kelimelerin hepsi geçmelidir.
export function ruleMatches(r: Rule, query: string, policyName: string): boolean {
  const q = fold(query.trim());
  if (!q) return true;
  const id = /^#?(\d+)$/.exec(q);
  if (id) return r.id === Number(id[1]);
  const hay = fold([policyName, r.comment, ...r.selectors.flatMap((s) => [s.selector, s.sid])].join("\n"));
  return q.split(/\s+/).every((w) => hay.includes(w));
}

const fold = (s: string) => s.toLocaleLowerCase("tr").replaceAll("ı", "i");

