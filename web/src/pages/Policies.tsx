import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { navigate } from "../router";
import { api, type BlockResponse, type Category, type Policy } from "../api";
import { useAuth } from "../auth";
import { blockResponseText } from "../format";
import { Badge, Confirm, ErrorBox, Field, Icon, Modal, PageHeader, Spinner, errText, useToast } from "../ui";

export default function Policies() {
  const { can } = useAuth();
  const manage = can("manage");
  const toast = useToast();
  const [policies, setPolicies] = useState<Policy[]>();
  const [cats, setCats] = useState<Category[]>([]);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<Policy | "new" | null>(null);
  const [deleting, setDeleting] = useState<Policy | null>(null);

  const load = useCallback(async () => {
    try {
      const [p, c] = await Promise.all([api.get<Policy[]>("/api/v1/policies"), api.get<Category[]>("/api/v1/categories")]);
      setPolicies(p);
      setCats(c);
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  const catByName = useMemo(() => new Map(cats.map((c) => [c.name, c])), [cats]);

  return (
    <>
      <PageHeader title="Politikalar" description="Engellenen kategoriler, SafeSearch ve engelleme cevabı. Beyaz/kara listeler Listeler menüsündedir.">
        {manage && (
          <button className="btn-primary" onClick={() => setEditing("new")}>
            <Icon name="plus" /> Yeni politika
          </button>
        )}
      </PageHeader>
      <ErrorBox error={error} />
      {!policies ? (
        <Spinner />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-3">
          {policies.map((p) => (
            <section key={p.id} className="card flex flex-col p-4">
              <div className="mb-3 flex items-start justify-between gap-2">
                <div>
                  <h2 className="font-semibold">{p.name}</h2>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    <Badge>{blockResponseText[p.block_response]}</Badge>
                    {p.allowlist_only && <Badge color="amber">Yalnızca beyaz liste</Badge>}
                    {p.safesearch && <Badge color="teal">SafeSearch</Badge>}
                    {p.is_default && <Badge color="blue">Varsayılan</Badge>}
                  </div>
                </div>
                {manage && (
                  <div className="flex shrink-0">
                    <button className="btn-ghost p-1.5" aria-label={`${p.name} düzenle`} onClick={() => setEditing(p)}>
                      <Icon name="edit" />
                    </button>
                    <button className="btn-ghost p-1.5 text-red-600 dark:text-red-400" aria-label={`${p.name} sil`} onClick={() => setDeleting(p)}>
                      <Icon name="trash" />
                    </button>
                  </div>
                )}
              </div>
              <div className="text-xs font-medium tracking-wide text-slate-500 uppercase dark:text-slate-400">Engellenen kategoriler</div>
              <div className="mt-1.5 mb-3 flex flex-wrap gap-1.5">
                {p.blocked_categories.length === 0 && <span className="text-sm text-slate-400">Yok</span>}
                {p.blocked_categories.map((c) => (
                  <Badge key={c} color="red">
                    {c}
                    {catByName.get(c)?.block_response ? " · " + blockResponseText[catByName.get(c)!.block_response as BlockResponse] : ""}
                  </Badge>
                ))}
              </div>
              <div className="mt-auto flex items-center gap-4 text-sm text-slate-600 dark:text-slate-400">
                <span>Beyaz liste: {p.whitelist.length}</span>
                <span>Kara liste: {p.blacklist.length}</span>
                <button className="ml-auto text-sky-700 hover:underline dark:text-sky-400" onClick={() => navigate(`/listeler?politika=${p.id}`)}>
                  Listeler →
                </button>
              </div>
            </section>
          ))}
        </div>
      )}
      {editing && (
        <PolicyForm
          policy={editing === "new" ? null : editing}
          cats={cats}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            toast("ok", "Politika kaydedildi");
            load();
          }}
        />
      )}
      {deleting && (
        <Confirm
          title="Politikayı sil"
          confirmText="Sil"
          message={
            <>
              <b>{deleting.name}</b> silinecek. Kurallarda kullanılan politika silinemez.
            </>
          }
          onClose={() => setDeleting(null)}
          onConfirm={async () => {
            try {
              await api.del(`/api/v1/policies/${deleting.id}`);
              toast("ok", "Politika silindi");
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

function PolicyForm({ policy, cats, onClose, onSaved }: { policy: Policy | null; cats: Category[]; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(policy?.name ?? "");
  const [resp, setResp] = useState<BlockResponse>(policy?.block_response ?? "nxdomain");
  const [safe, setSafe] = useState(policy?.safesearch ?? false);
  const [allowOnly, setAllowOnly] = useState(policy?.allowlist_only ?? false);
  const [blocked, setBlocked] = useState<string[]>(policy?.blocked_categories ?? []);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    const body = { name, block_response: resp, safesearch: safe, allowlist_only: allowOnly, blocked_categories: blocked };
    try {
      if (policy) await api.put(`/api/v1/policies/${policy.id}`, body, `"${policy.version}"`);
      else await api.post("/api/v1/policies", body);
      onSaved();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      wide
      title={policy ? `Politika: ${policy.name}` : "Yeni politika"}
      onClose={onClose}
      footer={
        <>
          <button className="btn-secondary" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn-primary" form="policy-form" disabled={busy}>
            Kaydet
          </button>
        </>
      }
    >
      <ErrorBox error={error} />
      <form id="policy-form" onSubmit={submit} className="flex flex-col gap-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Ad">
            <input className="w-full" value={name} onChange={(e) => setName(e.target.value)} required />
          </Field>
          <Field label="Engelleme cevabı">
            <select className="w-full" value={resp} onChange={(e) => setResp(e.target.value as BlockResponse)}>
              {(["nxdomain", "zero_ip", "block_page"] as BlockResponse[]).map((r) => (
                <option key={r} value={r}>
                  {blockResponseText[r]}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={safe} onChange={(e) => setSafe(e.target.checked)} />
          SafeSearch zorla (Google, Bing, YouTube orta düzey, DuckDuckGo)
        </label>
        <div>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={allowOnly} onChange={(e) => setAllowOnly(e.target.checked)} />
            Yalnızca beyaz liste (varsayılan engel)
          </label>
          {allowOnly && (
            <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">
              Beyaz listede olmayan her ad engellenir; kategoriler uygulanmaz (kara liste yalnızca çakışma kuralıyla: daha belirli ad veya aynı adda daha dar kapsam). "Tüm politikalar" kapsamlı beyaz girdiler bu politikayı da açar. İç domain, ters DNS ve filtre adresi
              etkilenmez. Varsayılan politikada açılırsa kuralı olmayan herkes internete erişemez.
            </p>
          )}
        </div>
        <fieldset>
          <legend className="field-label">Engellenen kategoriler</legend>
          <div className="grid max-h-64 grid-cols-2 gap-x-4 gap-y-1.5 overflow-y-auto rounded-md border border-slate-200 p-3 md:grid-cols-3 dark:border-slate-800">
            {cats.map((c) => (
              <label key={c.name} className="flex items-center gap-2" title={c.description}>
                <input
                  type="checkbox"
                  checked={blocked.includes(c.name)}
                  onChange={(e) => setBlocked(e.target.checked ? [...blocked, c.name] : blocked.filter((x) => x !== c.name))}
                />
                <span className="truncate">{c.name}</span>
                <span className="ml-auto text-xs text-slate-400 tabular-nums">{c.domain_count.toLocaleString("tr-TR")}</span>
              </label>
            ))}
          </div>
          <p className="mt-1 text-xs text-slate-500">Kategori bazında engelleme cevabı (ör. reklam için 0.0.0.0) politikadaki tipi ezer.</p>
        </fieldset>
        <div className="rounded-md border border-slate-200 p-3 text-sm dark:border-slate-800">
          <div className="field-label">Beyaz ve kara liste</div>
          {policy ? (
            <ListSummary policy={policy} />
          ) : (
            <p className="text-slate-500">Politika kaydedildikten sonra Listeler menüsünden girdi ekleyin. "Tüm politikalar" kapsamlı girdiler yeni politikaya da uygulanır.</p>
          )}
        </div>
      </form>
    </Modal>
  );
}

// Politikaya uygulanan liste girdilerinin salt okunur özeti.
function ListSummary({ policy }: { policy: Policy }) {
  const show = (ds: string[]) => (ds.length > 8 ? ds.slice(0, 8).join(", ") + ` … (+${ds.length - 8})` : ds.join(", ") || "—");
  return (
    <>
      <div className="grid grid-cols-[6rem_1fr] gap-x-2 gap-y-1">
        <span className="text-slate-500">Beyaz ({policy.whitelist.length})</span>
        <span className="font-mono text-xs">{show(policy.whitelist)}</span>
        <span className="text-slate-500">Kara ({policy.blacklist.length})</span>
        <span className="font-mono text-xs">{show(policy.blacklist)}</span>
      </div>
      <button type="button" className="mt-2 text-sky-700 hover:underline dark:text-sky-400" onClick={() => navigate(`/listeler?politika=${policy.id}`)}>
        Listeler menüsünde düzenle →
      </button>
    </>
  );
}
