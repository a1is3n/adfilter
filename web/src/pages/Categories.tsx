import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { api, type Category, type Source } from "../api";
import { useAuth } from "../auth";
import { blockResponseText, fmtDateTime, fmtRelative, intervalText } from "../format";
import { Badge, Confirm, ErrorBox, Field, Icon, Modal, PageHeader, Spinner, errText, useToast } from "../ui";

interface SourcesResp {
  sources: Source[];
  updater_enabled: boolean;
}

const kindText: Record<string, string> = { ut1: "UT1", hagezi: "Hagezi", url: "URL" };

function StatusBadge({ s }: { s: Source }) {
  if (!s.enabled) return <Badge>Kapalı</Badge>;
  switch (s.status) {
    case "ok":
      return <Badge color="green">Güncel</Badge>;
    case "error":
      return <Badge color="red">Hata</Badge>;
    case "pending":
      return <Badge color="amber">Onay bekliyor</Badge>;
    default:
      return <Badge color="blue">Bekliyor</Badge>;
  }
}

export default function Categories() {
  const { can } = useAuth();
  const manage = can("manage");
  const toast = useToast();
  const [cats, setCats] = useState<Category[]>();
  const [src, setSrc] = useState<SourcesResp>();
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [editing, setEditing] = useState<Source | null>(null);
  const [approving, setApproving] = useState<Source | null>(null);
  const [adding, setAdding] = useState(false);

  const load = useCallback(async () => {
    try {
      const [c, s] = await Promise.all([api.get<Category[]>("/api/v1/categories"), api.get<SourcesResp>("/api/v1/sources")]);
      setCats(c);
      setSrc(s);
      setError("");
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
    const t = setInterval(load, 20000);
    return () => clearInterval(t);
  }, [load]);

  const byCat = useMemo(() => new Map((src?.sources ?? []).map((s) => [s.category_id, s])), [src]);

  async function setResp(c: Category, v: string) {
    try {
      await api.patch(`/api/v1/categories/${c.id}`, { block_response: v });
      toast("ok", `${c.name}: ${blockResponseText[v]}`);
      load();
    } catch (e) {
      toast("error", errText(e));
    }
  }

  async function refresh(s: Source) {
    try {
      await api.post(`/api/v1/sources/${s.id}/refresh`);
      toast("ok", `${s.category} güncelleniyor`);
      setTimeout(load, 3000);
    } catch (e) {
      toast("error", errText(e));
    }
  }

  const f = filter.trim().toLowerCase();
  const shown = (cats ?? []).filter((c) => !f || c.name.includes(f) || c.description.toLowerCase().includes(f));

  return (
    <>
      <PageHeader title="Kategoriler ve kaynaklar" description="Blocklist kaynakları, güncelleme durumu ve kategori bazında engelleme cevabı.">
        <div className="relative">
          <Icon name="search" className="pointer-events-none absolute top-2 left-2.5 h-4 w-4 text-slate-400" />
          <input className="w-56 pl-8" placeholder="Kategori ara" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </div>
        {manage && (
          <button className="btn-primary" onClick={() => setAdding(true)}>
            <Icon name="plus" /> Kaynak ekle
          </button>
        )}
      </PageHeader>
      <ErrorBox error={error} />
      {src && !src.updater_enabled && (
        <ErrorBox error="Güncelleyici kapalı (updater.enabled): kaynaklar otomatik indirilmiyor." />
      )}
      <div className="card overflow-x-auto">
        {!cats || !src ? (
          <Spinner />
        ) : (
          <table className="w-full">
            <thead className="border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="th">Kategori</th>
                <th className="th">Kaynak</th>
                <th className="th text-right">Domain</th>
                <th className="th">Son güncelleme</th>
                <th className="th">Durum</th>
                <th className="th">Engelleme cevabı</th>
                {manage && <th className="th" />}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {shown.map((c) => {
                const s = byCat.get(c.id);
                return (
                  <tr key={c.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="td">
                      <div className="font-medium">{c.name}</div>
                      <div className="text-xs text-slate-500 dark:text-slate-400">{c.description}</div>
                    </td>
                    <td className="td">
                      {s ? (
                        <>
                          <Badge color="blue">{kindText[s.kind]}</Badge>
                          <span className="ml-1.5 text-xs text-slate-500">her {intervalText(s.interval_seconds)}</span>
                          <div className="mt-0.5 max-w-xs truncate font-mono text-[11px] text-slate-400" title={s.url}>
                            {s.url}
                          </div>
                        </>
                      ) : (
                        <span className="text-xs text-slate-400">{c.builtin ? "Yerleşik" : "Elle yüklenen"}</span>
                      )}
                    </td>
                    <td className="td text-right tabular-nums">{c.domain_count.toLocaleString("tr-TR")}</td>
                    <td className="td text-sm whitespace-nowrap" title={s?.last_attempt_at ? "Son deneme: " + fmtDateTime(s.last_attempt_at) : ""}>
                      {s?.last_success_at ? fmtRelative(s.last_success_at) : c.list_updated_at ? fmtRelative(c.list_updated_at) : "—"}
                    </td>
                    <td className="td max-w-xs">
                      {s ? <StatusBadge s={s} /> : <span className="text-slate-400">—</span>}
                      {s?.status === "error" && <div className="mt-1 text-xs break-words text-red-700 dark:text-red-400">{s.last_error}</div>}
                      {s?.status === "pending" && <div className="mt-1 text-xs text-amber-700 dark:text-amber-400">{s.pending_reason}</div>}
                    </td>
                    <td className="td">
                      {manage && !c.builtin ? (
                        <select
                          aria-label={`${c.name} engelleme cevabı`}
                          className="text-xs"
                          value={c.block_response}
                          onChange={(e) => setResp(c, e.target.value)}
                        >
                          {["", "nxdomain", "zero_ip", "block_page"].map((v) => (
                            <option key={v} value={v}>
                              {blockResponseText[v]}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="text-sm">{blockResponseText[c.block_response]}</span>
                      )}
                    </td>
                    {manage && (
                      <td className="td text-right whitespace-nowrap">
                        {s?.status === "pending" && (
                          <button className="btn-secondary mr-1 px-2 text-xs" onClick={() => setApproving(s)}>
                            Yine de uygula
                          </button>
                        )}
                        {s && (
                          <>
                            <button className="btn-ghost px-2 text-xs" onClick={() => refresh(s)} disabled={!src.updater_enabled}>
                              Şimdi güncelle
                            </button>
                            <button className="btn-ghost p-1.5" aria-label={`${c.name} kaynağını düzenle`} onClick={() => setEditing(s)}>
                              <Icon name="edit" />
                            </button>
                          </>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      {approving && (
        <Confirm
          title="Bekleyen listeyi uygula"
          confirmText="Yine de uygula"
          message={
            <>
              <b>{approving.category}</b> listesi {approving.domain_count.toLocaleString("tr-TR")} domainden{" "}
              <b>{approving.pending_count.toLocaleString("tr-TR")}</b> domaine düşüyor. Kaynakta bir sorun olabilir. Yine de uygulanırsa
              işlem denetim kaydına yazılır.
            </>
          }
          onClose={() => setApproving(null)}
          onConfirm={async () => {
            try {
              await api.post(`/api/v1/sources/${approving.id}/approve`);
              toast("ok", "Liste uygulandı");
            } catch (e) {
              toast("error", errText(e));
            }
            load();
          }}
        />
      )}
      {editing && (
        <SourceForm
          source={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            load();
          }}
        />
      )}
      {adding && (
        <AddSource
          onClose={() => setAdding(false)}
          onSaved={() => {
            setAdding(false);
            load();
          }}
        />
      )}
    </>
  );
}

const intervals: [number, string][] = [
  [3600, "1 saat"],
  [6 * 3600, "6 saat"],
  [12 * 3600, "12 saat"],
  [86400, "1 gün"],
  [7 * 86400, "1 hafta"],
];

function SourceForm({ source, onClose, onSaved }: { source: Source; onClose: () => void; onSaved: () => void }) {
  const [interval, setIntervalSec] = useState(source.interval_seconds);
  const [enabled, setEnabled] = useState(source.enabled);
  const [url, setUrl] = useState(source.url);
  const [error, setError] = useState("");
  const [del, setDel] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api.put(`/api/v1/sources/${source.id}`, { url, interval_seconds: interval, enabled }, `"${source.version}"`);
      onSaved();
    } catch (err) {
      setError(errText(err));
    }
  }
  return (
    <Modal
      title={`Kaynak: ${source.category}`}
      onClose={onClose}
      footer={
        <>
          <button className="btn-ghost mr-auto text-red-600 dark:text-red-400" onClick={() => setDel(true)}>
            Kaynağı sil
          </button>
          <button className="btn-secondary" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn-primary" form="source-form">
            Kaydet
          </button>
        </>
      }
    >
      <ErrorBox error={error} />
      <form id="source-form" onSubmit={submit} className="flex flex-col gap-3">
        <Field label="Adres">
          <input className="w-full font-mono text-xs" value={url} onChange={(e) => setUrl(e.target.value)} />
        </Field>
        <Field label="Güncelleme aralığı">
          <select className="w-full" value={interval} onChange={(e) => setIntervalSec(Number(e.target.value))}>
            {[...new Set([...intervals.map(([v]) => v), interval])]
              .sort((a, b) => a - b)
              .map((v) => (
                <option key={v} value={v}>
                  {intervals.find(([x]) => x === v)?.[1] ?? intervalText(v)}
                </option>
              ))}
          </select>
        </Field>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Otomatik güncelle
        </label>
      </form>
      {del && (
        <Confirm
          title="Kaynağı sil"
          confirmText="Sil"
          message="Kaynak silinir; kategori ve son indirilen listesi kalır."
          onClose={() => setDel(false)}
          onConfirm={async () => {
            await api.del(`/api/v1/sources/${source.id}`);
            onSaved();
          }}
        />
      )}
    </Modal>
  );
}

function AddSource({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [kind, setKind] = useState<"ut1" | "url">("ut1");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [desc, setDesc] = useState("");
  const [interval, setIntervalSec] = useState(86400);
  const [error, setError] = useState("");
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api.post("/api/v1/sources", { kind, category: name, url: kind === "url" ? url : "", interval_seconds: interval, description: desc });
      onSaved();
    } catch (err) {
      setError(errText(err));
    }
  }
  return (
    <Modal
      title="Kaynak ekle"
      onClose={onClose}
      footer={
        <>
          <button className="btn-secondary" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn-primary" form="add-source">
            Ekle
          </button>
        </>
      }
    >
      <ErrorBox error={error} />
      <form id="add-source" onSubmit={submit} className="flex flex-col gap-3">
        <Field label="Tür">
          <select className="w-full" value={kind} onChange={(e) => setKind(e.target.value as "ut1" | "url")}>
            <option value="ut1">UT1 kategorisi</option>
            <option value="url">Liste adresi (düz, hosts veya adblock biçimi)</option>
          </select>
        </Field>
        <Field label={kind === "ut1" ? "UT1 kategori adı (ör. forums, sports, remote-control)" : "Kategori adı"}>
          <input className="w-full font-mono" value={name} onChange={(e) => setName(e.target.value)} required />
        </Field>
        {kind === "url" && (
          <Field label="Adres">
            <input className="w-full font-mono text-xs" placeholder="https://" value={url} onChange={(e) => setUrl(e.target.value)} required />
          </Field>
        )}
        <Field label="Açıklama (isteğe bağlı)">
          <input className="w-full" value={desc} onChange={(e) => setDesc(e.target.value)} />
        </Field>
        <Field label="Güncelleme aralığı">
          <select className="w-full" value={interval} onChange={(e) => setIntervalSec(Number(e.target.value))}>
            {intervals.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </Field>
      </form>
    </Modal>
  );
}
