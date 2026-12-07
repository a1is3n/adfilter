import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { navigate, useQuery } from "../router";
import { ruleMatches } from "../rulefilter";
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  closestCenter,
  useSensor,
  useSensors,
  type DragEndEvent,
} from "@dnd-kit/core";
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import { ApiError, api, request, type Policy, type Rule, type RuleSelector, type Schedule, type SelectorType, type SimResult } from "../api";
import { useAuth } from "../auth";
import { dayNames, personText, reasonText, scheduleText, selectorKey, selectorText, selectorTypes, selectorTypesInline } from "../format";
import { ActionBadge, Badge, Confirm, Empty, ErrorBox, Icon, Modal, PageHeader, Spinner, errText, useToast, Field } from "../ui";

export default function Rules() {
  const { can } = useAuth();
  const toast = useToast();
  const manage = can("manage");
  const [rules, setRules] = useState<Rule[]>();
  const [etag, setEtag] = useState<string | null>(null);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const [deleting, setDeleting] = useState<Rule | null>(null);
  const [highlight, setHighlight] = useState(0);
  const [q, setQ] = useState("");
  const filtering = q.trim() !== "";

  const load = useCallback(async () => {
    try {
      const [r, p] = await Promise.all([request<Rule[]>("GET", "/api/v1/rules"), api.get<Policy[]>("/api/v1/policies")]);
      setRules(r.data);
      setEtag(r.etag);
      setPolicies(p);
      setError("");
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  const policyName = useMemo(() => new Map(policies.map((p) => [p.id, p.name])), [policies]);
  const shown = useMemo(
    () => (rules ?? []).filter((r) => ruleMatches(r, q, policyName.get(r.policy_id) ?? "")),
    [rules, q, policyName],
  );

  // Kuralı vurgulayıp satırına kaydırır (simülasyon ve /kurallar?id=44
  // bağlantıları: sorgu logu ve log ayrıntısı).
  const focus = useCallback((id: number) => {
    setHighlight(id);
    if (!id) return;
    requestAnimationFrame(() => document.getElementById(`rule-${id}`)?.scrollIntoView({ block: "center", behavior: "smooth" }));
  }, []);
  const focusId = Number(useQuery().get("id") ?? 0);
  useEffect(() => {
    if (!focusId || !rules) return;
    setQ("");
    focus(focusId);
  }, [focusId, rules, focus]);

  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );

  async function onDragEnd(e: DragEndEvent) {
    if (!rules || !e.over || e.active.id === e.over.id) return;
    const from = rules.findIndex((r) => r.id === e.active.id);
    const to = rules.findIndex((r) => r.id === e.over!.id);
    const next = arrayMove(rules, from, to);
    setRules(next); // iyimser güncelleme
    try {
      const r = await request<Rule[]>("PUT", "/api/v1/rules/order", { ids: next.map((x) => x.id) }, etag ? { "If-Match": etag } : {});
      setRules(r.data);
      setEtag(r.etag);
      toast("ok", "Öncelik sırası kaydedildi");
    } catch (err) {
      toast("error", err instanceof ApiError && err.status === 409 ? "Kurallar başka biri tarafından değiştirilmiş; liste yenilendi" : errText(err));
      load();
    }
  }

  async function toggle(rule: Rule) {
    try {
      await api.put(`/api/v1/rules/${rule.id}`, ruleInput({ ...rule, enabled: !rule.enabled }, rule.selectors), `"${rule.version}"`);
      load();
    } catch (e) {
      toast("error", errText(e));
      load();
    }
  }

  return (
    <>
      <PageHeader
        title="Kurallar"
        description={manage ? "Satırları sürükleyerek önceliği değiştirin: üstteki kural önce değerlendirilir." : "Kurallar öncelik sırasıyla."}
      >
        {manage && (
          <button className="btn-primary" onClick={() => setEditing("new")}>
            <Icon name="plus" /> Yeni kural
          </button>
        )}
      </PageHeader>
      <ErrorBox error={error} />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="card overflow-x-auto">
          {rules && rules.length > 0 && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-slate-200 px-4 py-2.5 dark:border-slate-800">
              <input
                type="search"
                aria-label="Kurallarda ara"
                className="w-full sm:w-72"
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="#17, grup, IP, politika, açıklama"
              />
              {filtering && (
                <span className="text-xs text-slate-500">
                  {shown.length}/{rules.length} kural{manage && " · arama açıkken sürükleyerek sıralama kapalı"}
                </span>
              )}
            </div>
          )}
          {!rules ? (
            <Spinner />
          ) : rules.length === 0 ? (
            <Empty>Henüz kural yok; tüm istemcilere varsayılan politika uygulanır.</Empty>
          ) : (
            <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
              <table className="w-full">
                <thead className="border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    {manage && <th className="th w-8" />}
                    <th className="th w-12">Sıra</th>
                    <th className="th w-14">ID</th>
                    <th className="th">Seçici</th>
                    <th className="th">Politika</th>
                    <th className="th">Zamanlama</th>
                    <th className="th">Açıklama</th>
                    <th className="th">Durum</th>
                    {manage && <th className="th" />}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  <SortableContext items={shown.map((r) => r.id)} strategy={verticalListSortingStrategy}>
                    {shown.map((r) => (
                      <RuleRow
                        key={r.id}
                        rule={r}
                        index={rules.indexOf(r)}
                        manage={manage}
                        sortable={manage && !filtering}
                        policy={policyName.get(r.policy_id) ?? `#${r.policy_id}`}
                        highlight={highlight === r.id}
                        onEdit={() => setEditing(r)}
                        onDelete={() => setDeleting(r)}
                        onToggle={() => toggle(r)}
                      />
                    ))}
                  </SortableContext>
                </tbody>
              </table>
              {shown.length === 0 && <Empty>Aramaya uyan kural yok</Empty>}
            </DndContext>
          )}
        </div>
        <Simulation onRule={focus} />
      </div>
      {editing && (
        <RuleForm
          rule={editing === "new" ? null : editing}
          rules={rules ?? []}
          policies={policies}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            toast("ok", "Kural kaydedildi");
            load();
          }}
        />
      )}
      {deleting && (
        <Confirm
          title="Kuralı sil"
          confirmText="Sil"
          message={
            <>
              Kural #{deleting.id} (
              {deleting.selectors.map((x, i) => (
                <span key={i}>
                  {i > 0 && ", "}
                  {selectorTypesInline[x.type]} <span className="font-mono">{x.selector || x.sid}</span>
                </span>
              ))}
              ) silinecek.
            </>
          }
          onClose={() => setDeleting(null)}
          onConfirm={async () => {
            try {
              await api.del(`/api/v1/rules/${deleting.id}`);
              toast("ok", "Kural silindi");
            } catch (e) {
              toast("error", errText(e));
            }
            load();
          }}
        />
      )}
    </>
  );
}

function RuleRow({
  rule,
  index,
  manage,
  sortable,
  policy,
  highlight,
  onEdit,
  onDelete,
  onToggle,
}: {
  rule: Rule;
  index: number;
  manage: boolean;
  sortable: boolean; // arama açıkken kapalı: sıralama tam liste ister
  policy: string;
  highlight: boolean;
  onEdit: () => void;
  onDelete: () => void;
  onToggle: () => void;
}) {
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({
    id: rule.id,
    disabled: !sortable,
  });
  return (
    <tr
      id={`rule-${rule.id}`}
      ref={setNodeRef}
      style={{ transform: CSS.Translate.toString(transform), transition }}
      className={`${isDragging ? "relative z-10 bg-white shadow-lg dark:bg-slate-800" : ""} ${
        highlight ? "bg-amber-50 dark:bg-amber-950/30" : ""
      } ${rule.enabled ? "" : "opacity-55"}`}
    >
      {manage && (
        <td className="td w-8 pr-0">
          <button
            ref={setActivatorNodeRef}
            {...attributes}
            {...listeners}
            className="cursor-grab rounded p-1 text-slate-400 hover:bg-slate-100 active:cursor-grabbing disabled:cursor-not-allowed disabled:opacity-30 dark:hover:bg-slate-800"
            disabled={!sortable}
            aria-label={`Kural ${rule.id} önceliğini değiştir`}
          >
            <Icon name="grip" />
          </button>
        </td>
      )}
      <td className="td text-slate-500 tabular-nums">{index + 1}</td>
      <td className="td font-mono text-xs whitespace-nowrap text-slate-500">#{rule.id}</td>
      <td className="td max-w-md">
        <div className="flex flex-wrap items-center gap-1.5">
          {rule.selectors.map((x, i) => (
            <SelectorTag key={i} s={x} locked={rule.locked} />
          ))}
        </div>
      </td>
      <td className="td font-medium">{policy}</td>
      <td className="td text-slate-500 dark:text-slate-400">
        {rule.schedules.length === 0
          ? "—"
          : rule.schedules.map((s, i) => (
              <div key={i} className="whitespace-nowrap">
                {scheduleText(s)}
              </div>
            ))}
      </td>
      <td className="td max-w-xs text-slate-500 dark:text-slate-400">{rule.comment}</td>
      <td className="td">
        {manage ? (
          <button onClick={onToggle} title={rule.enabled ? "Pasifleştir" : "Etkinleştir"}>
            {rule.enabled ? <Badge color="green">Etkin</Badge> : <Badge>Pasif</Badge>}
          </button>
        ) : rule.enabled ? (
          <Badge color="green">Etkin</Badge>
        ) : (
          <Badge>Pasif</Badge>
        )}
      </td>
      {manage && (
        <td className="td whitespace-nowrap text-right">
          <button className="btn-ghost p-1.5" onClick={onEdit} aria-label="Düzenle" title="Düzenle">
            <Icon name="edit" />
          </button>
          <button className="btn-ghost p-1.5 text-red-600 dark:text-red-400" onClick={onDelete} aria-label="Sil" title="Sil">
            <Icon name="trash" />
          </button>
        </td>
      )}
    </tr>
  );
}

// Kural listesindeki seçici etiketi: tür, değer; kilitli ağ seçicisinde kilit,
// başka kurallarda da geçiyorsa uyarı.
function SelectorTag({ s, locked }: { s: RuleSelector; locked: boolean }) {
  const dir = s.type === "user" || s.type === "group";
  const also = s.also_in ?? [];
  return (
    <span
      className="inline-flex max-w-full items-center gap-1 rounded-md border border-slate-200 px-1.5 py-0.5 dark:border-slate-700"
      title={s.sid ? `SID ${s.sid}` : undefined}
    >
      <span className={`text-[11px] font-medium ${dir ? "text-sky-700 dark:text-sky-400" : "text-slate-500"}`}>
        {selectorTypes[s.type]}
      </span>
      <span className="truncate font-mono text-[13px]">{s.selector || s.sid}</span>
      {locked && !dir && (
        <span title="Kilitli: kullanıcıya bakılmaz" className="text-amber-600 dark:text-amber-400">
          <Icon name="lock" />
        </span>
      )}
      {also.length > 0 && (
        <span title={`Başka kurallarda da var: ${also.map((id) => "#" + id).join(", ")}`} className="text-amber-600 dark:text-amber-400">
          <Icon name="alert" />
        </span>
      )}
    </span>
  );
}

const placeholders: Record<SelectorType, string> = { user: "ahmet", group: "Muhasebe", ip: "10.1.2.3", subnet: "10.1.2.0/24" };
const valueLabels: Record<SelectorType, string> = { user: "Kullanıcı adı", group: "Grup adı", ip: "IP adresi", subnet: "Subnet (CIDR)" };

// RADIUS (hotspot) sanal gruplarının öneri listesi; kurallarda kullanılan
// diğer radius: grupları da eklenir.
const radiusDefaults = ["radius:personel", "radius:misafir", "radius:yuklenici"];

type SelDraft = { type: SelectorType; selector: string; sid: string; lookup?: string };

function ruleInput(r: Partial<Rule>, sels: SelDraft[]) {
  return {
    selectors: sels.map((s) => ({ type: s.type, selector: s.selector, sid: s.sid })),
    policy_id: r.policy_id,
    locked: r.locked ?? false,
    enabled: r.enabled ?? true,
    schedules: r.schedules ?? [],
    comment: r.comment ?? "",
  };
}

function RuleForm({
  rule,
  rules,
  policies,
  onClose,
  onSaved,
}: {
  rule: Rule | null;
  rules: Rule[];
  policies: Policy[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const [r, setR] = useState<Partial<Rule>>(
    rule ?? { policy_id: policies[0]?.id, locked: false, enabled: true, comment: "", schedules: [] },
  );
  const [sels, setSels] = useState<SelDraft[]>(
    rule ? rule.selectors.map((x) => ({ type: x.type, selector: x.selector, sid: x.sid })) : [{ type: "group", selector: "", sid: "" }],
  );
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<Rule>) => setR((x) => ({ ...x, ...p }));
  const setSel = (i: number, p: Partial<SelDraft>) => setSels((l) => l.map((x, j) => (j === i ? { ...x, ...p } : x)));
  const hasNet = sels.some((x) => x.type === "ip" || x.type === "subnet");

  // Uyarılar: kural içinde tekrar (kaydetme reddedilir) ve başka kurallarda
  // da geçen seçici (yalnızca bilgi).
  const keys = sels.map((x) => (x.selector.trim() || x.sid ? selectorKey(x) : ""));
  const others = useMemo(() => {
    const m = new Map<string, number[]>();
    for (const o of rules) {
      if (o.id === rule?.id) continue;
      for (const x of o.selectors) {
        const k = selectorKey(x);
        m.set(k, [...(m.get(k) ?? []), o.id]);
      }
    }
    return m;
  }, [rules, rule]);

  async function resolve(i: number) {
    const x = sels[i];
    setSel(i, { lookup: "" });
    try {
      const kind = x.type === "user" ? "users" : "groups";
      const res = await api.get<{ sid: string; name: string }>(`/api/v1/directory/${kind}?name=${encodeURIComponent(x.selector)}`);
      setSel(i, { sid: res.sid, selector: res.name, lookup: `Dizinde bulundu: ${res.name}` });
    } catch (e) {
      setSel(i, { sid: "", lookup: errText(e) });
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const body = ruleInput({ ...r, locked: hasNet && r.locked }, sels);
      if (rule) await api.put(`/api/v1/rules/${rule.id}`, body, `"${rule.version}"`);
      else await api.post("/api/v1/rules", body);
      onSaved();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  const scheds = r.schedules ?? [];
  const setSched = (i: number, p: Partial<Schedule>) => set({ schedules: scheds.map((x, j) => (j === i ? { ...x, ...p } : x)) });
  const radiusGroups = [
    ...new Set([
      ...radiusDefaults,
      ...rules.flatMap((r) => r.selectors.filter((x) => x.type === "group" && x.selector.startsWith("radius:")).map((x) => x.selector)),
    ]),
  ].sort();
  return (
    <Modal
      title={rule ? `Kural #${rule.id}` : "Yeni kural"}
      onClose={onClose}
      footer={
        <>
          <button className="btn-secondary" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn-primary" form="rule-form" disabled={busy}>
            Kaydet
          </button>
        </>
      }
    >
      <ErrorBox error={error} />
      <form id="rule-form" onSubmit={submit} className="flex flex-col gap-4">
        <fieldset className="flex flex-col gap-3">
          <legend className="field-label">Seçiciler (herhangi biri eşleşirse kural uygulanır)</legend>
          {sels.map((x, i) => {
            // RADIUS sanal grupları (radius:<ad>) dizinde yok; adla eşleşir.
            const radius = x.type === "group" && x.selector.trim().startsWith("radius:");
            const dir = (x.type === "user" || x.type === "group") && !radius;
            const dup = keys[i] !== "" && keys.indexOf(keys[i]) < i;
            const also = keys[i] ? (others.get(keys[i]) ?? []) : [];
            return (
              <div key={i} className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800">
                <div className="flex flex-wrap gap-2 sm:flex-nowrap">
                  <select
                    aria-label={`Seçici ${i + 1} türü`}
                    className="w-full sm:w-32"
                    value={x.type}
                    onChange={(e) => setSel(i, { type: e.target.value as SelectorType, sid: "", lookup: "" })}
                  >
                    {Object.entries(selectorTypes).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                  <input
                    aria-label={`Seçici ${i + 1}: ${valueLabels[x.type]}`}
                    className="min-w-0 flex-1 font-mono"
                    value={x.selector}
                    placeholder={placeholders[x.type]}
                    onChange={(e) => setSel(i, { selector: e.target.value, sid: "", lookup: "" })}
                    required={!x.sid}
                    list={x.type === "group" ? "radius-groups" : undefined}
                  />
                  {dir && (
                    <button type="button" className="btn-secondary shrink-0" onClick={() => resolve(i)} disabled={!x.selector}>
                      Dizinde ara
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-ghost shrink-0 p-1.5 text-red-600 disabled:opacity-40 dark:text-red-400"
                    onClick={() => setSels((l) => l.filter((_, j) => j !== i))}
                    disabled={sels.length === 1}
                    aria-label={`Seçici ${i + 1}'i çıkar`}
                    title="Çıkar"
                  >
                    <Icon name="trash" />
                  </button>
                </div>
                {dir && (
                  <p className="mt-1 text-xs text-slate-500">
                    {x.sid ? <span className="font-mono">SID {x.sid}</span> : "SID ile eşleşme için dizinde arayın; ad değişse de kural geçerli kalır."}
                    {x.lookup && <span className="ml-1">· {x.lookup}</span>}
                  </p>
                )}
                {radius && <p className="mt-1 text-xs text-slate-500">RADIUS (hotspot) sanal grubu: oturumu RADIUS bildiren kişilere uygulanır.</p>}
                {dup && <p className="mt-1 text-xs text-red-600 dark:text-red-400">Bu seçici kuralda zaten var.</p>}
                {also.length > 0 && (
                  <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">
                    Başka kurallarda da var: {also.map((id) => "#" + id).join(", ")}. Hangisinin uygulanacağını öncelik belirler.
                  </p>
                )}
              </div>
            );
          })}
          <button
            type="button"
            className="btn-secondary self-start"
            onClick={() => setSels((l) => [...l, { type: l[l.length - 1]?.type ?? "group", selector: "", sid: "" }])}
            disabled={sels.length >= 100}
          >
            <Icon name="plus" /> Seçici ekle
          </button>
          <datalist id="radius-groups">
            {radiusGroups.map((g) => (
              <option key={g} value={g} />
            ))}
          </datalist>
        </fieldset>
        <Field label="Politika">
          <select className="w-full" value={r.policy_id} onChange={(e) => set({ policy_id: Number(e.target.value) })}>
            {policies.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </Field>
        <div className="flex flex-wrap gap-6">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={r.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Etkin
          </label>
          <label
            className={`flex items-center gap-2 ${hasNet ? "" : "opacity-50"}`}
            title="IP ve subnet seçicilerine uygulanır: bu ağlarda kullanıcıya bakılmaz. Aynı kuraldaki kullanıcı/grup seçicileri normal sırasında değerlendirilir."
          >
            <input type="checkbox" checked={hasNet && r.locked} disabled={!hasNet} onChange={(e) => set({ locked: e.target.checked })} />
            Kilitli (IP/subnet seçicilerinde kullanıcıya bakılmaz)
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={scheds.length > 0}
              onChange={(e) => set({ schedules: e.target.checked ? [{ days: ["pzt", "sal", "çar", "per", "cum"], start: "08:00", end: "18:00" }] : [] })}
            />
            Zamanlama
          </label>
        </div>
        {scheds.length > 0 && (
          <div className="flex flex-col gap-2">
            <p className="text-xs text-slate-500">
              Aralıklardan herhangi biri tutarsa kural etkindir (Europe/Istanbul). Bitiş başlangıçtan önceyse aralık gece yarısını geçer
              (ör. 22:00–02:00).
            </p>
            {scheds.map((sch, i) => (
              <div key={i} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="mb-3 flex flex-wrap gap-1.5">
                  {dayNames.map(([k, label]) => {
                    const on = sch.days?.includes(k);
                    return (
                      <button
                        type="button"
                        key={k}
                        className={`btn px-2.5 ${on ? "bg-teal-700 text-white" : "border border-slate-300 dark:border-slate-700"}`}
                        onClick={() => setSched(i, { days: on ? sch.days!.filter((d) => d !== k) : [...(sch.days ?? []), k] })}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
                <div className="flex items-center gap-2 text-sm">
                  <input type="time" aria-label={`Aralık ${i + 1} başlangıç`} value={sch.start} onChange={(e) => setSched(i, { start: e.target.value })} />
                  <span>–</span>
                  <input type="time" aria-label={`Aralık ${i + 1} bitiş`} value={sch.end} onChange={(e) => setSched(i, { end: e.target.value })} />
                  <button
                    type="button"
                    className="btn-ghost ml-auto p-1.5 text-red-600 dark:text-red-400"
                    onClick={() => set({ schedules: scheds.filter((_, j) => j !== i) })}
                    aria-label={`Aralık ${i + 1}'i çıkar`}
                    title="Çıkar"
                  >
                    <Icon name="trash" />
                  </button>
                </div>
              </div>
            ))}
            <button
              type="button"
              className="btn-secondary self-start"
              onClick={() => set({ schedules: [...scheds, { ...scheds[scheds.length - 1], days: [...(scheds[scheds.length - 1].days ?? [])] }] })}
              disabled={scheds.length >= 20}
            >
              <Icon name="plus" /> Aralık ekle
            </button>
          </div>
        )}
        <Field label="Açıklama">
          <input className="w-full" value={r.comment} onChange={(e) => set({ comment: e.target.value })} />
        </Field>
      </form>
    </Modal>
  );
}

function Simulation({ onRule }: { onRule: (id: number) => void }) {
  const { can } = useAuth();
  const withUser = can("manage") || can("logs"); // yalnızca view: kullanıcı belirtilemez (KVKK)
  const [ip, setIp] = useState("");
  const [user, setUser] = useState("");
  const [domain, setDomain] = useState("");
  const [res, setRes] = useState<SimResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api.post<SimResult>("/api/v1/simulate", { ip, domain, username: user || undefined });
      setRes(r);
      onRule(r.rule_id);
    } catch (err) {
      setRes(null);
      onRule(0);
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card h-fit">
      <h2 className="flex items-center gap-2 border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">
        <Icon name="sim" /> Simülasyon
      </h2>
      <form onSubmit={run} className="flex flex-col gap-3 p-4">
        <Field label="İstemci IP">
          <input className="w-full font-mono" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.1.2.3" required />
        </Field>
        {withUser && (
        <Field label="Kullanıcı (isteğe bağlı)">
          <input
            className="w-full"
            value={user}
            onChange={(e) => setUser(e.target.value)}
            placeholder="Boşsa IP'deki gerçek oturum kullanılır"
          />
        </Field>
        )}
        <Field label="Domain">
          <input className="w-full font-mono" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="www.example.com" required />
        </Field>
        <button className="btn-primary" disabled={busy}>
          Sına
        </button>
        <ErrorBox error={error} />
      </form>
      {res && (
        <div className="border-t border-slate-200 p-4 text-sm dark:border-slate-800">
          <div className="mb-3 flex items-center justify-between">
            <span className="font-mono">{res.domain}</span>
            <ActionBadge action={res.action} />
          </div>
          <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5">
            <dt className="text-slate-500">Politika</dt>
            <dd className="font-medium">{res.exempt ? "— (muaf)" : res.forwarded ? "— (yönlendirildi)" : res.policy?.name}</dd>
            <dt className="text-slate-500">Kural</dt>
            <dd>
              {res.rule_id ? (
                <>
                  <button className="text-sky-700 hover:underline dark:text-sky-400" onClick={() => onRule(res.rule_id)}>
                    #{res.rule_id}
                  </button>
                  {res.selector ? " · " + selectorText(res.selector) : ""}
                  {res.schedule_range ? ` · ${scheduleText(res.schedule_range)}` : ""} (tabloda vurgulandı)
                </>
              ) : res.exempt || res.forwarded ? (
                "—"
              ) : (
                "Varsayılan politika"
              )}
            </dd>
            {res.list_entry && (
              <>
                <dt className="text-slate-500">Liste girdisi</dt>
                <dd>
                  <button className="text-sky-700 hover:underline dark:text-sky-400" onClick={() => navigate("/listeler")}>
                    #{res.list_entry.id}
                  </button>{" "}
                  ({res.list_entry.scope})
                </dd>
              </>
            )}
            <dt className="text-slate-500">Adım</dt>
            <dd>{reasonText[res.exempt ? "exempt" : res.forwarded ? "forwarded" : (res.reason_code ?? "")] ?? res.reason_code}</dd>
            <dt className="text-slate-500">Oturum</dt>
            <dd>
              {res.session.source === "none"
                ? "Yok"
                : `${personText(res.session)} (${res.session.source === "active" ? "IP'deki gerçek oturum" : "simüle"})`}
              {res.session.groups && res.session.groups.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1">
                  {res.session.groups.map((g) => (
                    <Badge key={g.sid || g.name}>{g.name || g.sid}</Badge>
                  ))}
                </div>
              )}
            </dd>
          </dl>
          <p className="mt-3 rounded-md bg-slate-50 p-2.5 text-[13px] leading-relaxed dark:bg-slate-800/60">{res.explanation}</p>
          <p className="mt-2 text-xs text-slate-500">{res.note}</p>
        </div>
      )}
    </section>
  );
}
