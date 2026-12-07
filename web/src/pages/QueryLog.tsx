import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { api, type ListEntry, type LogRow, type Policy, type Rule } from "../api";
import { useAuth } from "../auth";
import { navigate } from "../router";
import { clientAddr, fmtDateTime, personText, rowCategories, fmtTime, fromLocalInput, reasonText, selectorText, selectorTypes, selectorTypesInline, toLocalInput } from "../format";
import { RevealUser } from "../person";
import { keyed, liveSince, liveStart, mergeLive, type Keyed, type LiveState } from "../livelog";
import { ActionBadge, Badge, Empty, ErrorBox, Icon, Modal, PageHeader, Spinner, errText, Field } from "../ui";

interface Filters {
  from: string; // datetime-local (İstanbul)
  to: string;
  user: string;
  person: string; // RADIUS kişi numarası (satırdaki kişiye tıklayınca); user ile birlikte verilmez
  personLabel: string; // kişinin panel gösterimi (yalnızca ekranda)
  ip: string;
  domain: string;
  action: "" | "allow" | "block";
  category: string;
  group: string;
  node: string;
  policy: string; // politika ID'si
  rule: string; // kural ID'si
}

interface Result {
  rows: LogRow[];
  truncated: boolean;
  matched_people?: number; // kişi araması yapıldıysa
  people_truncated?: boolean;
}

// Kişi araması sonucu: "3 kişi eşleşti".
type Matched = { n: number; more: boolean } | null;
const matchedOf = (r: Result): Matched => (r.matched_people != null ? { n: r.matched_people, more: !!r.people_truncated } : null);

const LIVE_INTERVAL = 2000;
// Görüntülenen satır sayısı (arama sayfası ve canlı akış); tarayıcıda hatırlanır.
const PAGE_SIZES = [50, 100, 200];
const PAGE_SIZE_KEY = "adfilter.querylog.rows";

function savedPageSize(): number {
  try {
    const n = Number(localStorage.getItem(PAGE_SIZE_KEY));
    if (PAGE_SIZES.includes(n)) return n;
  } catch {
    // depolama kapalı
  }
  return 100;
}

function emptyFilters(): Filters {
  const now = new Date();
  return {
    from: toLocalInput(new Date(now.getTime() - 3600_000)),
    to: "",
    user: "",
    person: "",
    personLabel: "",
    ip: "",
    domain: "",
    action: "",
    category: "",
    group: "",
    node: "",
    policy: "",
    rule: "",
  };
}

function params(f: Filters, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams();
  const add = (k: string, v: string) => v.trim() && p.set(k, v.trim());
  add("from", fromLocalInput(f.from));
  add("to", fromLocalInput(f.to));
  add("user", f.user);
  add("person", f.person);
  add("ip", f.ip);
  add("domain", f.domain);
  add("action", f.action);
  add("category", f.category);
  add("group", f.group);
  add("node", f.node);
  add("policy", f.policy);
  add("rule", f.rule);
  for (const [k, v] of Object.entries(extra)) p.set(k, v);
  return p.toString();
}

// Adlar: politikalar ve kurallar sayfa açılışında bir kez okunur (satır başına
// istek yok). Detay penceresiyle aynı yetki: "view" yoksa yalnızca numara.
interface Names {
  policies: Map<number, Policy>;
  rules: Map<number, Rule>;
}

function useNames(): Names {
  const { can } = useAuth();
  const view = can("view");
  const [names, setNames] = useState<Names>({ policies: new Map(), rules: new Map() });
  useEffect(() => {
    if (!view) return;
    Promise.all([api.get<Policy[]>("/api/v1/policies"), api.get<Rule[]>("/api/v1/rules")])
      .then(([p, r]) => setNames({ policies: new Map(p.map((x) => [x.id, x])), rules: new Map(r.map((x) => [x.id, x])) }))
      .catch(() => {});
  }, [view]);
  return names;
}

// Kural etiketi: ilk seçici, birden çoksa "+N" (ör. "grup Destek +2 #7").
const ruleLabel = (r: Rule) => {
  const first = r.selectors[0] ?? r;
  const more = r.selectors.length > 1 ? ` +${r.selectors.length - 1}` : "";
  return `${selectorTypesInline[first.type]} ${first.selector}${more} #${r.id}`;
};

// Satırın kural etiketi: eşleşen seçici (yeni satırlar), yoksa kuralın kendisi.
const rowRuleLabel = (row: LogRow, r?: Rule) =>
  row.selector ? `${selectorText(row.selector)} #${row.rule_id}` : r ? ruleLabel(r) : `kural #${row.rule_id}`;

// Tablodaki "Kategori" hücresi: engelleyen kategori vurgulu, adın diğer
// kategorileri (izinli satırda hepsi) soluk; çoksa ilk 3 ve "+N".
function CategoryCell({ row }: { row: LogRow }) {
  const { main, extra, more } = rowCategories(row);
  return (
    <span title={row.categories?.length ? `Adın kategorileri: ${row.categories.join(", ")}` : undefined}>
      {main && <span className="font-medium">{main}</span>}
      {extra.length > 0 && (
        <span className="text-slate-400 dark:text-slate-500">
          {main && " · "}
          {extra.join(", ")}
          {more > 0 && ` +${more}`}
        </span>
      )}
    </span>
  );
}

// Tablodaki "Politika / Kural" hücresi.
// Kural etiketi Kurallar sayfasına bağlantıdır (o sayfa view yetkisi ister).
function Decision({ row, names, view }: { row: LogRow; names: Names; view: boolean }) {
  if (row.match_kind === "exempt") return <span className="text-slate-500">muaf</span>;
  if (row.match_kind === "forwarded") return <span className="text-slate-500">yönlendirme</span>;
  const p = names.policies.get(row.policy_id);
  const r = row.rule_id ? names.rules.get(row.rule_id) : undefined;
  return (
    <>
      <div className="truncate font-medium" title={p?.name}>
        {p?.name ?? (row.policy_id ? `#${row.policy_id}` : "—")}
      </div>
      <div className="truncate text-slate-500" title={r ? ruleLabel(r) : undefined}>
        {!row.rule_id ? (
          "varsayılan"
        ) : view ? (
          <a
            href={`/kurallar?id=${row.rule_id}`}
            className="text-sky-700 hover:underline dark:text-sky-400"
            onClick={(e) => {
              e.preventDefault();
              e.stopPropagation(); // satır tıklaması ayrıntıyı açar
              navigate(`/kurallar?id=${row.rule_id}`);
            }}
          >
            {rowRuleLabel(row, r)}
          </a>
        ) : (
          rowRuleLabel(row, r)
        )}
      </div>
      {row.list_entry > 0 && (row.match_kind === "whitelist" || row.match_kind === "blacklist") && (
        <div className={row.match_kind === "whitelist" ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}>
          {row.match_kind === "whitelist" ? "beyaz" : "kara"} #{row.list_entry}
        </div>
      )}
    </>
  );
}

export default function QueryLog() {
  const names = useNames();
  const canView = useAuth().can("view");
  const [filters, setFilters] = useState<Filters>(emptyFilters);
  const [applied, setApplied] = useState<Filters>(filters);
  const [rows, setRows] = useState<Keyed[] | null>(null);
  const [truncated, setTruncated] = useState(false);
  const [matched, setMatched] = useState<Matched>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState(false);
  const [detail, setDetail] = useState<LogRow | null>(null);
  const [pageSize, setPageSize] = useState(savedPageSize);
  const liveState = useRef<LiveState>(liveStart(0));
  const paused = useLivePause(live);
  const tableTop = paused.ref;

  const search = useCallback(async (f: Filters, limit: number) => {
    setBusy(true);
    setError("");
    try {
      const r = await api.get<Result>(`/api/v1/logs?${params(f, { limit: String(limit) })}`);
      setRows(keyed(r.rows));
      setTruncated(r.truncated);
      setMatched(matchedOf(r));
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }, []);

  // Canlı akışta satır sayısı değişince yeniden aranmaz; akış kırpar.
  const liveRef = useRef(live);
  liveRef.current = live;
  useEffect(() => {
    if (!liveRef.current) search(applied, pageSize);
  }, [applied, pageSize, search]);

  // Canlı akış: önceki istek bitince 2 sn sonra yenisi gider; sekme arka
  // plandayken veya tablo aşağı kaydırılmışken durur (satırlar okunurken
  // kaymaz), dönünce kaçırılanları da alır. Yoklama görülen en yeni satırın
  // biraz gerisinden başlar; tekrarları mergeLive ayıklar. Sunucu aynı
  // filtreyle gelen yoklamaları audit'e tekrar yazmaz (yalnızca başlangıç ve
  // filtre değişikliği).
  useEffect(() => {
    if (!live || paused.on) return;
    const cur = liveState.current;
    if (cur.rows.length > pageSize) {
      liveState.current = { ...cur, rows: cur.rows.slice(0, pageSize) };
      setRows(liveState.current.rows);
    }
    let stop = false;
    let timer: number | undefined;
    const tick = async () => {
      const since = liveSince(liveState.current);
      const f = { ...applied, from: "", to: "" };
      try {
        const r = await api.get<Result>(`/api/v1/logs?${params(f, { from: new Date(since).toISOString(), live: "1", limit: "1000" })}`);
        if (stop) return;
        const next = mergeLive(liveState.current, r.rows, since, pageSize);
        if (next.rows !== liveState.current.rows) setRows(next.rows);
        liveState.current = next;
        setMatched(matchedOf(r));
        setError("");
      } catch (e) {
        if (stop) return;
        setError(errText(e));
      }
      timer = window.setTimeout(tick, LIVE_INTERVAL);
    };
    tick();
    return () => {
      stop = true;
      window.clearTimeout(timer);
    };
  }, [live, paused.on, applied, pageSize]);

  function submit(e: FormEvent) {
    e.preventDefault();
    setLive(false);
    setApplied({ ...filters });
  }

  async function older() {
    if (!rows?.length) return;
    try {
      const f = { ...applied, to: "" };
      const r = await api.get<Result>(`/api/v1/logs?${params(f, { to: rows[rows.length - 1].ts, limit: String(pageSize) })}`);
      setRows([...rows, ...keyed(r.rows)]);
      setTruncated(r.truncated);
    } catch (e) {
      setError(errText(e));
    }
  }

  const set = (p: Partial<Filters>) => setFilters((f) => ({ ...f, ...p }));
  // Satırdaki kişiye göre filtrele: kişi numarasıyla (tam kullanıcı adı
  // istemciye gelmez). Görünen sonucun filtresinden türer (formdaki henüz
  // uygulanmamış değişiklikler alınmaz); canlı akış sürüyorsa yeni filtreyle
  // baştan başlar.
  function byPerson(r: LogRow) {
    const f = { ...applied, user: "", person: String(r.person), personLabel: personText(r) };
    setFilters(f);
    if (live) {
      liveState.current = liveStart(Date.now());
      setRows([]);
    }
    setApplied(f);
  }
  return (
    <>
      <PageHeader title="Sorgu logu" description="Ham DNS sorguları. Her arama denetim kaydına yazılır.">
        <label className="flex items-center gap-2 text-sm text-slate-500">
          Satır
          <select
            value={pageSize}
            onChange={(e) => {
              const n = Number(e.target.value);
              setPageSize(n);
              try {
                localStorage.setItem(PAGE_SIZE_KEY, String(n));
              } catch {
                // depolama kapalı
              }
            }}
          >
            {PAGE_SIZES.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
        <button
          className={live ? "btn-primary" : "btn-secondary"}
          onClick={() => {
            if (!live) {
              setApplied({ ...filters });
              setRows([]);
              liveState.current = liveStart(Date.now());
            }
            setLive(!live);
          }}
        >
          <Icon name={live ? "pause" : "play"} />
          {live ? "Canlı akışı durdur" : "Canlı akış"}
        </button>
      </PageHeader>

      <form onSubmit={submit} className="card mb-4 grid grid-cols-2 gap-3 p-4 md:grid-cols-4 xl:grid-cols-8">
        <Field label="Başlangıç" className="col-span-2">
          <input type="datetime-local" className="w-full" value={filters.from} onChange={(e) => set({ from: e.target.value })} disabled={live} />
        </Field>
        <Field label="Bitiş (boş: şimdi)" className="col-span-2">
          <input type="datetime-local" className="w-full" value={filters.to} onChange={(e) => set({ to: e.target.value })} disabled={live} />
        </Field>
        {filters.person ? (
          <Field label="Kullanıcı">
            <div className="flex h-[34px] items-center gap-1 rounded-md border border-slate-300 bg-slate-50 px-2 text-sm dark:border-slate-700 dark:bg-slate-800">
              <span className="truncate" title={filters.personLabel}>
                {filters.personLabel}
              </span>
              <button
                type="button"
                className="ml-auto text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                title="Kişi filtresini kaldır"
                onClick={() => set({ person: "", personLabel: "" })}
              >
                <Icon name="x" />
              </button>
            </div>
          </Field>
        ) : (
          <TextFilter label="Kullanıcı" value={filters.user} onChange={(v) => set({ user: v })} placeholder="ahmet, ad soyad, 4471" />
        )}
        <TextFilter label="IP / subnet" value={filters.ip} onChange={(v) => set({ ip: v })} placeholder="10.1.2.0/24" mono />
        <TextFilter label="Domain" value={filters.domain} onChange={(v) => set({ domain: v })} placeholder="example.com" mono />
        <Field label="Eylem">
          <select className="w-full" value={filters.action} onChange={(e) => set({ action: e.target.value as Filters["action"] })}>
            <option value="">Tümü</option>
            <option value="block">Engellenen</option>
            <option value="allow">İzin verilen</option>
          </select>
        </Field>
        <TextFilter label="Kategori" value={filters.category} onChange={(v) => set({ category: v })} placeholder="ads" />
        <TextFilter label="Grup" value={filters.group} onChange={(v) => set({ group: v })} placeholder="Muhasebe" />
        <TextFilter label="Düğüm" value={filters.node} onChange={(v) => set({ node: v })} placeholder="dns1" />
        {/* Adlar yalnızca "view" ile okunur; yoksa seçim gösterilmez. */}
        {names.policies.size > 0 && (
          <Field label="Politika">
            <select className="w-full" value={filters.policy} onChange={(e) => set({ policy: e.target.value })}>
              <option value="">Tümü</option>
              {[...names.policies.values()].map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        {names.rules.size > 0 && (
          <Field label="Kural">
            <select className="w-full" value={filters.rule} onChange={(e) => set({ rule: e.target.value })}>
              <option value="">Tümü</option>
              {[...names.rules.values()].map((r) => (
                <option key={r.id} value={r.id}>
                  {ruleLabel(r)}
                </option>
              ))}
            </select>
          </Field>
        )}
        <div className="col-span-2 flex items-end gap-2 md:col-span-1 xl:col-span-2">
          <button className="btn-primary" disabled={busy}>
            <Icon name="search" /> Ara
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => {
              const f = emptyFilters();
              setFilters(f);
              setApplied(f);
              setLive(false);
            }}
          >
            Temizle
          </button>
        </div>
      </form>

      <ErrorBox error={error} />
      <div ref={tableTop} className="card overflow-x-auto">
        {live && paused.on && (
          <div className="flex items-center gap-2 border-b border-slate-200 px-4 py-2 text-xs text-amber-700 dark:border-slate-800 dark:text-amber-400">
            <Icon name="pause" />
            {paused.hidden ? "Canlı akış duraklatıldı: sekme arka planda" : "Canlı akış duraklatıldı: en üste dönünce devam eder"}
          </div>
        )}
        {/* Kaydırınca duran akışta tablonun üstündeki şerit ekran dışında kalır;
            bu yüzden ekranın altında da gösterilir. */}
        {live &&
          paused.on &&
          !paused.hidden &&
          createPortal(
            <div
              role="status"
              className="fixed bottom-4 left-1/2 z-30 flex max-w-[calc(100vw-2rem)] -translate-x-1/2 flex-wrap items-center justify-center gap-x-3 gap-y-1 rounded-full border border-amber-300 bg-amber-50 px-4 py-2 text-sm text-amber-800 shadow-lg dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200"
            >
              <span className="flex items-center gap-2 font-medium">
                <Icon name="pause" /> Canlı akış duraklatıldı
              </span>
              <button className="btn-primary px-3 py-1 text-xs whitespace-nowrap" onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })}>
                <Icon name="play" /> En üste dön ve devam et
              </button>
            </div>,
            document.body,
          )}
        {live && !paused.on && (
          <div className="flex items-center gap-2 border-b border-slate-200 px-4 py-2 text-xs text-teal-700 dark:border-slate-800 dark:text-teal-300">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-teal-500 opacity-75" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-teal-500" />
            </span>
            Canlı: her 2 saniyede yeni sorgular ekleniyor (en çok {pageSize} satır)
          </div>
        )}
        {matched && (
          <div className="border-b border-slate-200 px-4 py-2 text-xs text-slate-500 dark:border-slate-800">
            {matched.more
              ? `${matched.n}+ kişi eşleşti; yalnızca en son görülen ${matched.n} kişinin sorguları gösteriliyor, aramayı daraltın`
              : `${matched.n} kişi eşleşti`}
          </div>
        )}
        {rows === null ? (
          <Spinner />
        ) : rows.length === 0 ? (
          <Empty>{live ? "Yeni sorgu bekleniyor…" : "Bu filtrelere uyan sorgu yok"}</Empty>
        ) : (
          <table className="w-full">
            <thead className="border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="th">Zaman</th>
                <th className="th">İstemci</th>
                <th className="th">Domain</th>
                <th className="th">Tür</th>
                <th className="th">Eylem</th>
                <th className="th">Kategori</th>
                <th className="th">Politika / Kural</th>
                <th className="th">Yanıt</th>
                <th className="th text-right">ms</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {rows.map((r) => (
                <tr key={r._k} className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40" onClick={() => setDetail(r)}>
                  <td className="td whitespace-nowrap font-mono text-xs text-slate-500" title={fmtDateTime(r.ts)}>
                    {fmtTime(r.ts)}
                  </td>
                  <td className="td whitespace-nowrap">
                    <div className="font-medium">
                      {r.person ? (
                        <button
                          type="button"
                          className="text-left hover:text-sky-700 hover:underline dark:hover:text-sky-400"
                          title="Bu kişinin sorgularını göster"
                          onClick={(e) => {
                            e.stopPropagation();
                            byPerson(r);
                          }}
                        >
                          {personText(r)}
                        </button>
                      ) : (
                        personText(r) || <span className="text-slate-400">—</span>
                      )}
                    </div>
                    <div className="font-mono text-xs text-slate-500">{r.client_ip}</div>
                  </td>
                  <td className="td max-w-md font-mono text-[13px] break-all">
                    {r.qname}
                    {r.cname && <div className="text-xs text-amber-700 dark:text-amber-400">CNAME → {r.cname}</div>}
                  </td>
                  <td className="td text-xs">{r.qtype}</td>
                  <td className="td">
                    <ActionBadge action={r.action} />
                  </td>
                  <td className="td text-xs">
                    <CategoryCell row={r} />
                  </td>
                  <td className="td max-w-44 min-w-28 text-xs">
                    <Decision row={r} names={names} view={canView} />
                  </td>
                  <td className="td text-xs">{r.rcode}</td>
                  <td className="td text-right text-xs tabular-nums">{r.latency_ms}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {!live && truncated && (
          <div className="border-t border-slate-200 p-3 text-center dark:border-slate-800">
            <button className="btn-secondary" onClick={older}>
              Daha eski sorgular
            </button>
          </div>
        )}
      </div>
      {detail && <Detail row={detail} onClose={() => setDetail(null)} />}
    </>
  );
}

// Canlı akışın duraklaması: sekme gizliyken veya tablonun üstü ekranın
// dışına kaydırılmışken.
function useLivePause(live: boolean) {
  const ref = useRef<HTMLDivElement>(null);
  const [hidden, setHidden] = useState(() => document.hidden);
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    if (!live) {
      setScrolled(false);
      return;
    }
    const onVis = () => setHidden(document.hidden);
    const onScroll = () => setScrolled((ref.current?.getBoundingClientRect().top ?? 0) < 0);
    onVis();
    onScroll();
    document.addEventListener("visibilitychange", onVis);
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("scroll", onScroll);
    };
  }, [live]);
  return { ref, hidden, on: hidden || scrolled };
}

function TextFilter({
  label,
  value,
  onChange,
  placeholder,
  mono,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  mono?: boolean;
}) {
  return (
    <Field label={label}>
      <input className={`w-full ${mono ? "font-mono" : ""}`} value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

// Detay: "neden engellendi/izin verildi" — kural ve politika adları (izleyici
// yetkisi varsa) API'den okunur.
function Detail({ row, onClose }: { row: LogRow; onClose: () => void }) {
  const { can } = useAuth();
  const [rule, setRule] = useState<Rule | null>(null);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [entry, setEntry] = useState<ListEntry | "gone" | null>(null);
  useEffect(() => {
    if (!can("view")) return;
    if (row.rule_id) api.get<Rule>(`/api/v1/rules/${row.rule_id}`).then(setRule).catch(() => setRule(null));
    if (row.policy_id) api.get<Policy>(`/api/v1/policies/${row.policy_id}`).then(setPolicy).catch(() => setPolicy(null));
    if (row.list_entry) api.get<ListEntry>(`/api/v1/lists/${row.list_entry}`).then(setEntry).catch(() => setEntry("gone"));
  }, [row, can]);

  const why = useMemo(() => {
    const parts: string[] = [];
    if (row.match_kind === "exempt") return [`Muaf domain (${row.matched}): filtre uygulanmadı.`];
    if (row.match_kind === "forwarded") return [`Koşullu yönlendirme: ${row.matched} → ${row.upstream || "?"}; filtre uygulanmadı.`];
    const step = reasonText[row.reason] ?? row.reason;
    parts.push(
      row.rule_id
        ? `${step}: kural #${row.rule_id}${row.selector ? ` (${selectorText(row.selector)})` : rule ? ` (${selectorTypes[rule.type]} ${rule.selector})` : ""} → politika ${policy?.name ?? "#" + row.policy_id}.`
        : `${step}: politika ${policy?.name ?? "#" + row.policy_id}.`,
    );
    // Merkezi liste girdisi: kapsam bugünkü hâlidir (sorgudan sonra değişmiş olabilir).
    const listName = (kind: string) =>
      `merkezi ${kind} #${row.list_entry}` +
      (entry === "gone" ? " (girdi artık yok)" : entry ? ` (${entry.scope_text}${entry.expired ? ", süresi doldu" : ""})` : "");
    switch (row.match_kind) {
      case "category":
        parts.push(`Domain "${row.category}" kategorisinde (liste girdisi: ${row.matched}).`);
        break;
      case "blacklist":
        parts.push(
          row.list_entry
            ? `Karar: ${listName("kara liste")}, eşleşen ${row.matched}.`
            : `Domain politikanın özel kara listesinde (${row.matched}).`,
        );
        break;
      case "whitelist":
        parts.push(
          row.list_entry
            ? `Karar: ${listName("beyaz liste")}, eşleşen ${row.matched}; kategoriler uygulanmadı.`
            : `Domain politikanın beyaz listesinde (${row.matched}); kategoriler uygulanmadı.`,
        );
        break;
      case "not_allowlisted":
        parts.push("Politika yalnızca beyaz liste modunda ve domain beyaz listede yok.");
        break;
      case "canary":
        parts.push("Firefox DoH canary domaini: her zaman NXDOMAIN döner.");
        break;
      default:
        if (row.action === "allow") {
          parts.push(
            row.categories?.length
              ? `Domainin kategorileri (${row.categories.join(", ")}) bu politikada engelli değil.`
              : "Domain politikanın hiçbir listesinde yok.",
          );
        }
    }
    if (row.cname) parts.push(`Engel sorgu adından değil, upstream cevabındaki CNAME hedefinden geldi: ${row.cname} (CNAME gizleme).`);
    return parts.filter(Boolean);
  }, [row, rule, policy, entry]);

  const fields: [string, string][] = [
    ["Zaman", fmtDateTime(row.ts)],
    ["Düğüm", row.node],
    ["İstemci", clientAddr(row)],
    ["Kullanıcı", personText(row) || "—"],
    ["Grup (kural)", row.grp || "—"],
    ["Eşleşen seçici", row.selector ? selectorText(row.selector) : "—"],
    ["Sorgu", `${row.qname} ${row.qtype}`],
    ["Kategoriler", row.categories?.length ? row.categories.join(", ") : "—"],
    ["Yanıt", `${row.rcode} · ${row.latency_ms} ms`],
  ];
  return (
    <Modal title="Sorgu ayrıntısı" onClose={onClose} wide>
      <div className="mb-4 flex items-center gap-3">
        <span className="font-mono text-base break-all">{row.qname}</span>
        <ActionBadge action={row.action} />
        {row.category && <Badge color="amber">{row.category}</Badge>}
      </div>
      <div className="mb-4 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <h3 className="mb-2 text-sm font-semibold">{row.action === "block" ? "Neden engellendi?" : "Neden izin verildi?"}</h3>
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {why.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
        {row.rule_id > 0 && can("view") && (
          <button className="mt-2 text-sm text-sky-700 hover:underline dark:text-sky-400" onClick={() => navigate(`/kurallar?id=${row.rule_id}`)}>
            Kural #{row.rule_id}'i Kurallar sayfasında aç
          </button>
        )}
      </div>
      <dl className="grid grid-cols-[140px_1fr] gap-x-4 gap-y-1.5 text-sm">
        {fields.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-slate-500">{k}</dt>
            <dd className="font-mono text-[13px] break-all">{v}</dd>
          </div>
        ))}
        {!!row.person && (
          <div className="contents">
            <dt className="text-slate-500">Tam kullanıcı adı</dt>
            <dd className="text-[13px]">
              <RevealUser person={row.person} />
            </dd>
          </div>
        )}
      </dl>
    </Modal>
  );
}
