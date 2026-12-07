import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { api, type ListEntry, type ListKind, type ListScope, type Policy } from "../api";
import { useAuth } from "../auth";
import { fmtDateTime, fromLocalInput, toLocalInput } from "../format";
import { navigate, useQuery } from "../router";
import { Badge, Confirm, Empty, ErrorBox, Field, Icon, Modal, PageHeader, Spinner, errText, useToast } from "../ui";

const kindText: Record<ListKind, string> = { allow: "Beyaz", block: "Kara" };

const scopeText: Record<ListScope, string> = {
  all: "Tüm politikalar (ileride açılacaklar dahil)",
  all_except_allowlist_only: "Tüm politikalar, yalnızca beyaz liste politikaları hariç",
  policies: "Seçilen politikalar",
};

// Girdinin politikaya uygulanıp uygulanmadığı (sunucudaki kuralla aynı).
function appliesTo(e: ListEntry, p: Policy): boolean {
  if (e.scope === "all") return true;
  if (e.scope === "all_except_allowlist_only") return !p.allowlist_only;
  return e.policy_ids.includes(p.id);
}

export default function Lists() {
  const { can } = useAuth();
  const manage = can("manage");
  const toast = useToast();
  const query = useQuery();
  const [entries, setEntries] = useState<ListEntry[]>();
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [error, setError] = useState("");
  const [kind, setKind] = useState<"" | ListKind>("");
  const [status, setStatus] = useState<"active" | "expired" | "">("active");
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState<ListEntry | "new" | null>(null);
  const [deleting, setDeleting] = useState<ListEntry | null>(null);
  const policyFilter = Number(query.get("politika") ?? 0);

  const load = useCallback(async () => {
    try {
      const [e, p] = await Promise.all([api.get<ListEntry[]>("/api/v1/lists"), api.get<Policy[]>("/api/v1/policies")]);
      setEntries(e);
      setPolicies(p);
    } catch (err) {
      setError(errText(err));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  const policy = policies.find((p) => p.id === policyFilter);
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (entries ?? []).filter(
      (e) =>
        (!kind || e.kind === kind) &&
        (!status || (status === "expired") === e.expired) &&
        (!q || e.domain.includes(q) || e.note.toLowerCase().includes(q)) &&
        (!policy || appliesTo(e, policy)),
    );
  }, [entries, kind, status, search, policy]);

  return (
    <>
      <PageHeader title="Listeler" description="Merkezi beyaz ve kara liste. Her girdi tüm politikalara veya seçilen politikalara uygulanır; alt alan adları dahildir.">
        {manage && (
          <button className="btn-primary" onClick={() => setEditing("new")}>
            <Icon name="plus" /> Yeni girdi
          </button>
        )}
      </PageHeader>
      <ErrorBox error={error} />
      <details className="card mb-4 p-4 text-sm text-slate-600 dark:text-slate-400">
        <summary className="cursor-pointer font-medium text-slate-800 dark:text-slate-200">Liste nasıl uygulanır?</summary>
        <ul className="mt-2 list-disc space-y-1 pl-5">
          <li>
            Sıra: DoH canary &gt; beyaz liste &gt; (yalnızca beyaz liste politikasında: engel) &gt; kara liste &gt; kategoriler &gt; SafeSearch.
            Beyaz liste kara listeyi ve kategorileri ezer.
          </li>
          <li>
            <b>Çakışma:</b> bir ada hem beyaz hem kara girdi uyuyorsa önce <b>ada daha yakın (daha belirli) girdi kazanır</b> (beyaz kurum.example
            ile kara takip.kurum.example → engel); ad aynıysa <b>daha dar kapsamlı olan</b> (az politikaya uygulanan; politikaya özel girdi
            "tüm politikalar" girdisini ezer); ad ve kapsam da aynıysa kara kazanır.
          </li>
          <li>
            "Tüm politikalar" kapsamındaki beyaz girdi <b>yalnızca beyaz liste</b> politikalarını da açar. Bunu istemiyorsanız "yalnızca beyaz liste
            politikaları hariç" kapsamını seçin.
          </li>
          <li>
            Süreli girdi bitiş zamanında devreden çıkar (en geç 30 sn içinde), denetim kaydına ve Graylog'a yazılır; kayıt burada "süresi doldu"
            olarak kalır.
          </li>
          <li>
            <b>Muaf domainler</b> (Ayarlar) bundan ayrıdır: politikadan önce uygulanır, filtrelenmez ve varsayılan olarak loglanmaz; yalnızca iç domain
            gibi altyapı adları içindir. Bu listeler politika içinde çalışır ve her sorgu loglanır (logda girdi numarasıyla).
          </li>
        </ul>
      </details>
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <Field label="Ara">
          <input className="w-56" placeholder="domain veya not" value={search} onChange={(e) => setSearch(e.target.value)} />
        </Field>
        <Field label="Tip">
          <select value={kind} onChange={(e) => setKind(e.target.value as "" | ListKind)}>
            <option value="">Tümü</option>
            <option value="allow">Beyaz</option>
            <option value="block">Kara</option>
          </select>
        </Field>
        <Field label="Politika">
          <select value={policyFilter} onChange={(e) => navigate(Number(e.target.value) ? `/listeler?politika=${e.target.value}` : "/listeler")}>
            <option value={0}>Tümü</option>
            {policies.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Durum">
          <select value={status} onChange={(e) => setStatus(e.target.value as "active" | "expired" | "")}>
            <option value="active">Etkin</option>
            <option value="expired">Süresi dolmuş</option>
            <option value="">Tümü</option>
          </select>
        </Field>
      </div>
      {policy && (
        <p className="mb-3 text-sm text-slate-600 dark:text-slate-400">
          <b>{policy.name}</b> politikasına uygulanan girdiler{policy.allowlist_only ? " (yalnızca beyaz liste politikası)" : ""}.
        </p>
      )}
      <div className="card overflow-x-auto">
        {!entries ? (
          <Spinner />
        ) : shown.length === 0 ? (
          <Empty>Girdi yok</Empty>
        ) : (
          <table className="w-full">
            <thead className="border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="th">#</th>
                <th className="th">Tip</th>
                <th className="th">Domain</th>
                <th className="th">Kapsam</th>
                <th className="th">Not</th>
                <th className="th">Ekleyen</th>
                <th className="th">Bitiş</th>
                {manage && <th className="th" />}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {shown.map((e) => (
                <tr key={e.id} className={e.expired ? "opacity-60" : ""}>
                  <td className="td font-mono text-xs text-slate-500">{e.id}</td>
                  <td className="td">
                    <Badge color={e.kind === "allow" ? "green" : "red"}>{kindText[e.kind]}</Badge>
                  </td>
                  <td className="td font-mono text-sm">{e.domain}</td>
                  <td className="td text-sm">{e.scope === "policies" ? e.scope_text : <Badge color="blue">{e.scope_text}</Badge>}</td>
                  <td className="td max-w-xs truncate text-sm" title={e.note}>
                    {e.note}
                  </td>
                  <td className="td whitespace-nowrap text-xs">
                    <div>{e.created_by}</div>
                    <div className="text-slate-500">{fmtDateTime(e.created_at)}</div>
                  </td>
                  <td className="td whitespace-nowrap text-xs">
                    {e.expired ? <Badge color="amber">Süresi doldu</Badge> : e.expires_at ? fmtDateTime(e.expires_at) : <span className="text-slate-400">Süresiz</span>}
                    {e.expired && e.expires_at && <div className="text-slate-500">{fmtDateTime(e.expires_at)}</div>}
                  </td>
                  {manage && (
                    <td className="td whitespace-nowrap text-right">
                      <button className="btn-ghost p-1.5" aria-label={`${e.domain} düzenle`} onClick={() => setEditing(e)}>
                        <Icon name="edit" />
                      </button>
                      <button className="btn-ghost p-1.5 text-red-600 dark:text-red-400" aria-label={`${e.domain} sil`} onClick={() => setDeleting(e)}>
                        <Icon name="trash" />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {editing && (
        <EntryForm
          entry={editing === "new" ? null : editing}
          policies={policies}
          presetPolicy={policy}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            setEditing(null);
            toast("ok", msg);
            load();
          }}
        />
      )}
      {deleting && (
        <Confirm
          title="Girdiyi sil"
          confirmText="Sil"
          message={
            <>
              {kindText[deleting.kind]} liste girdisi <b>{deleting.domain}</b> ({deleting.scope_text}) silinecek.
            </>
          }
          onClose={() => setDeleting(null)}
          onConfirm={async () => {
            try {
              await api.del(`/api/v1/lists/${deleting.id}`);
              toast("ok", "Girdi silindi");
            } catch (err) {
              toast("error", errText(err));
            }
            load();
          }}
        />
      )}
    </>
  );
}

const durations: [string, string][] = [
  ["", "Süresiz"],
  ["1", "1 gün"],
  ["7", "7 gün"],
  ["30", "30 gün"],
  ["date", "Tarih seç"],
];

function EntryForm({
  entry,
  policies,
  presetPolicy,
  onClose,
  onSaved,
}: {
  entry: ListEntry | null;
  policies: Policy[];
  presetPolicy?: Policy;
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const [kind, setKind] = useState<ListKind>(entry?.kind ?? "allow");
  const [domains, setDomains] = useState(entry?.domain ?? "");
  const [scope, setScope] = useState<ListScope>(entry?.scope ?? (presetPolicy ? "policies" : "all"));
  const [ids, setIds] = useState<number[]>(entry?.policy_ids ?? (presetPolicy ? [presetPolicy.id] : []));
  const [note, setNote] = useState(entry?.note ?? "");
  const [dur, setDur] = useState(entry?.expires_at && !entry.expired ? "date" : "");
  const [until, setUntil] = useState(entry?.expires_at && !entry.expired ? toLocalInput(new Date(entry.expires_at)) : "");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const allowOnly = policies.filter((p) => p.allowlist_only);
  const opens = kind !== "allow" ? [] : scope === "all" ? allowOnly : scope === "policies" ? allowOnly.filter((p) => ids.includes(p.id)) : [];

  function expiresAt(): string | null {
    if (dur === "") return null;
    if (dur === "date") return until ? fromLocalInput(until) : null;
    return new Date(Date.now() + Number(dur) * 86400_000).toISOString();
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    const base = { kind, scope, policy_ids: scope === "policies" ? ids : [], note, expires_at: expiresAt() };
    try {
      if (entry) {
        await api.put(`/api/v1/lists/${entry.id}`, { ...base, domain: domains.trim() }, `"${entry.version}"`);
        onSaved("Girdi kaydedildi");
        return;
      }
      // Yeni girdi: her satır ayrı bir girdi olur.
      const list = domains
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter(Boolean);
      if (list.length === 0) throw new Error("En az bir domain girin");
      const failed: string[] = [];
      for (const d of list) {
        try {
          await api.post("/api/v1/lists", { ...base, domain: d });
        } catch (err) {
          failed.push(`${d}: ${errText(err)}`);
        }
      }
      if (failed.length === list.length) throw new Error(failed.join("\n"));
      if (failed.length > 0) {
        setDomains(failed.map((f) => f.split(":")[0]).join("\n"));
        setError(`${list.length - failed.length} girdi eklendi, şunlar eklenemedi:\n${failed.join("\n")}`);
        return;
      }
      onSaved(list.length > 1 ? `${list.length} girdi eklendi` : "Girdi eklendi");
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      wide
      title={entry ? `Girdi #${entry.id}` : "Yeni liste girdisi"}
      onClose={onClose}
      footer={
        <>
          <button className="btn-secondary" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn-primary" form="list-form" disabled={busy}>
            Kaydet
          </button>
        </>
      }
    >
      <ErrorBox error={error} />
      <form id="list-form" onSubmit={submit} className="flex flex-col gap-4">
        <fieldset className="flex gap-4">
          <legend className="field-label">Tip</legend>
          {(["allow", "block"] as ListKind[]).map((k) => (
            <label key={k} className="flex items-center gap-2">
              <input type="radio" name="kind" checked={kind === k} onChange={() => setKind(k)} />
              {k === "allow" ? "Beyaz liste (izin ver)" : "Kara liste (engelle)"}
            </label>
          ))}
        </fieldset>
        <Field label={entry ? "Domain (alt alan adları dahil)" : "Domain (her satıra bir tane; alt alan adları dahil)"}>
          {entry ? (
            <input className="w-full font-mono" value={domains} onChange={(e) => setDomains(e.target.value)} required />
          ) : (
            <textarea className="h-24 w-full font-mono text-xs" value={domains} onChange={(e) => setDomains(e.target.value)} required />
          )}
        </Field>
        <fieldset>
          <legend className="field-label">Kapsam</legend>
          <div className="flex flex-col gap-1.5">
            {(["all", "all_except_allowlist_only", "policies"] as ListScope[]).map((s) => (
              <label key={s} className="flex items-center gap-2">
                <input type="radio" name="scope" checked={scope === s} onChange={() => setScope(s)} />
                {scopeText[s]}
              </label>
            ))}
          </div>
          {scope === "policies" && (
            <div className="mt-2 rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <div className="mb-2 flex gap-2 text-xs">
                <button type="button" className="btn-ghost px-2 py-1" onClick={() => setIds(policies.map((p) => p.id))}>
                  Mevcut tümünü seç
                </button>
                <button type="button" className="btn-ghost px-2 py-1" onClick={() => setIds([])}>
                  Temizle
                </button>
              </div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 md:grid-cols-3">
                {policies.map((p) => (
                  <label key={p.id} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={ids.includes(p.id)}
                      onChange={(e) => setIds(e.target.checked ? [...ids, p.id] : ids.filter((x) => x !== p.id))}
                    />
                    <span className="truncate">{p.name}</span>
                    {p.allowlist_only && <Badge color="amber">YBL</Badge>}
                  </label>
                ))}
              </div>
              <p className="mt-2 text-xs text-slate-500">"Mevcut tümü" yalnızca bugünkü politikaları seçer; ileride açılacaklar için "Tüm politikalar" kapsamını kullanın.</p>
            </div>
          )}
          {opens.length > 0 && (
            <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">
              Bu beyaz girdi yalnızca beyaz liste modundaki şu politikaları da açar: <b>{opens.map((p) => p.name).join(", ")}</b>.
              {scope === "all" && " İstemiyorsanız \"yalnızca beyaz liste politikaları hariç\" kapsamını seçin."}
            </p>
          )}
        </fieldset>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Süre">
            <select className="w-full" value={dur} onChange={(e) => setDur(e.target.value)}>
              {durations.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
          </Field>
          {dur === "date" && (
            <Field label="Bitiş (İstanbul saati)">
              <input type="datetime-local" className="w-full" value={until} onChange={(e) => setUntil(e.target.value)} required />
            </Field>
          )}
        </div>
        {entry?.expired && <p className="text-xs text-slate-500">Bu girdinin süresi doldu; kaydedince yeni süreyle yeniden etkinleşir.</p>}
        <Field label="Not (neden, talep eden)">
          <textarea className="h-16 w-full text-sm" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}
