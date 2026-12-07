import { useCallback, useEffect, useState } from "react";
import { api, type AuditEntry } from "../api";
import { fmtDateTime } from "../format";
import { Badge, Empty, ErrorBox, PageHeader, Spinner, errText } from "../ui";

const actionText: Record<string, string> = {
  create: "Oluşturma",
  update: "Güncelleme",
  delete: "Silme",
  reorder: "Sıralama",
  revoke: "İptal",
  login: "Giriş",
  logout: "Çıkış",
  login_failed: "Hatalı giriş",
  login_blocked: "Giriş engellendi",
  login_denied: "Giriş reddedildi",
  session_end: "Oturum sonlandı",
  permissions_changed: "Yetki değişti",
  search: "Log araması",
  denied: "Yetkisiz erişim",
  token_use: "Token kullanımı",
  token_rejected: "Token reddedildi",
  update_list: "Liste güncellendi",
  approve_list: "Liste elle onaylandı",
  refresh: "Güncelleme istendi",
  expire: "Süresi doldu",
};

const warn = new Set(["login_failed", "login_blocked", "login_denied", "denied", "token_rejected"]);

export default function Audit() {
  const [rows, setRows] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState("");
  const [hideTokens, setHideTokens] = useState(false);

  const load = useCallback(async (before = 0) => {
    try {
      const r = await api.get<AuditEntry[]>(`/api/v1/audit?limit=100${before ? `&before=${before}` : ""}`);
      setRows((cur) => (before ? [...(cur ?? []), ...r] : r));
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  const shown = (rows ?? []).filter((r) => !hideTokens || r.action !== "token_use");
  return (
    <>
      <PageHeader title="Denetim kaydı" description="Kim, ne zaman, neyi değiştirdi; girişler ve sorgu logu aramaları.">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={hideTokens} onChange={(e) => setHideTokens(e.target.checked)} />
          Token kullanımlarını gizle
        </label>
      </PageHeader>
      <ErrorBox error={error} />
      <div className="card overflow-x-auto">
        {!rows ? (
          <Spinner />
        ) : shown.length === 0 ? (
          <Empty>Kayıt yok</Empty>
        ) : (
          <table className="w-full">
            <thead className="border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="th">Zaman</th>
                <th className="th">Kim</th>
                <th className="th">İşlem</th>
                <th className="th">Nesne</th>
                <th className="th">Ayrıntı</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {shown.map((r) => (
                <tr key={r.id}>
                  <td className="td whitespace-nowrap text-xs text-slate-500">{fmtDateTime(r.ts)}</td>
                  <td className="td whitespace-nowrap">
                    <div className="font-medium">{r.actor}</div>
                    <div className="font-mono text-xs text-slate-500">{r.remote_addr}</div>
                  </td>
                  <td className="td">
                    <Badge color={warn.has(r.action) ? "red" : r.action === "search" ? "amber" : "slate"}>{actionText[r.action] ?? r.action}</Badge>
                  </td>
                  <td className="td text-sm">
                    {r.entity}
                    {r.entity_key && <span className="ml-1 font-mono text-xs text-slate-500">{r.entity_key}</span>}
                  </td>
                  <td className="td max-w-xl">
                    {r.after != null && (
                      <code className="block truncate text-xs text-slate-600 dark:text-slate-400" title={JSON.stringify(r.after)}>
                        {JSON.stringify(r.after)}
                      </code>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {rows && rows.length > 0 && rows.length % 100 === 0 && (
          <div className="border-t border-slate-200 p-3 text-center dark:border-slate-800">
            <button className="btn-secondary" onClick={() => load(rows[rows.length - 1].id)}>
              Daha eski kayıtlar
            </button>
          </div>
        )}
      </div>
    </>
  );
}
