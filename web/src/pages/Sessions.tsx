import { useCallback, useEffect, useState } from "react";
import { api, type Session } from "../api";
import { useAuth } from "../auth";
import { fmtDateTime, fmtRelative, personText, sourceText } from "../format";
import { RevealUser } from "../person";
import { Badge, Confirm, Empty, ErrorBox, Icon, PageHeader, Spinner, errText, useToast } from "../ui";

export default function Sessions() {
  const { can } = useAuth();
  const toast = useToast();
  const [sessions, setSessions] = useState<Session[]>();
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [drop, setDrop] = useState<Session | null>(null);

  const load = useCallback(async () => {
    try {
      setSessions(await api.get<Session[]>("/api/v1/sessions"));
      setError("");
    } catch (e) {
      setError(errText(e));
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);

  const f = filter.trim().toLowerCase();
  const shown = (sessions ?? []).filter(
    (s) =>
      !f ||
      s.ip.includes(f) ||
      personText(s).toLowerCase().includes(f) ||
      s.policy_name.toLowerCase().includes(f) ||
      (s.groups ?? []).some((g) => g.name.toLowerCase().includes(f)),
  );

  return (
    <>
      <PageHeader title="Aktif oturumlar" description="Heartbeat (Kerberos) ve RADIUS ile açılan IP → kullanıcı eşleşmeleri ve uygulanan politika">
        <div className="relative">
          <Icon name="search" className="pointer-events-none absolute top-2 left-2.5 h-4 w-4 text-slate-400" />
          <input className="w-64 pl-8" placeholder="IP, kullanıcı, grup, politika" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </div>
      </PageHeader>
      <ErrorBox error={error} />
      <div className="card overflow-x-auto">
        {!sessions ? (
          <Spinner />
        ) : shown.length === 0 ? (
          <Empty>{sessions.length ? "Filtreye uyan oturum yok" : "Aktif oturum yok"}</Empty>
        ) : (
          <table className="w-full">
            <thead className="border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="th">IP</th>
                <th className="th">Kullanıcı</th>
                <th className="th">Kaynak</th>
                <th className="th">Gruplar</th>
                <th className="th">Etkin politika</th>
                <th className="th">Son görülme</th>
                <th className="th">Bitiş</th>
                {can("manage") && <th className="th" />}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {shown.map((s) => (
                <tr key={s.ip} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="td font-mono">{s.ip}</td>
                  <td className="td">
                    <div className="font-medium">{personText(s)}</div>
                    {!!s.person && <RevealUser person={s.person} />}
                  </td>
                  <td className="td text-xs">{sourceText(s.source)}</td>
                  <td className="td">
                    <div className="flex max-w-md flex-wrap gap-1">
                      {(s.groups ?? []).map((g) => (
                        <Badge key={g.sid || g.name}>{g.name || g.sid}</Badge>
                      ))}
                    </div>
                  </td>
                  <td className="td">
                    <div className="font-medium">{s.policy_name}</div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">{s.reason}</div>
                  </td>
                  <td className="td whitespace-nowrap" title={fmtDateTime(s.last_seen)}>
                    {fmtRelative(s.last_seen)}
                  </td>
                  <td className="td whitespace-nowrap text-slate-500" title={fmtDateTime(s.expires_at)}>
                    {fmtRelative(s.expires_at)}
                  </td>
                  {can("manage") && (
                    <td className="td text-right">
                      <button className="btn-ghost px-2 text-red-600 dark:text-red-400" onClick={() => setDrop(s)}>
                        Düşür
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {drop && (
        <Confirm
          title="Oturumu düşür"
          confirmText="Düşür"
          message={
            <>
              <b>{personText(drop)}</b> kullanıcısının <span className="font-mono">{drop.ip}</span> adresindeki oturumu silinecek. Bu
              IP'ye bir sonraki {drop.source === "radius" ? "RADIUS bildirimine" : "heartbeat'e"} kadar ağ kuralları ve varsayılan
              politika uygulanır.
            </>
          }
          onClose={() => setDrop(null)}
          onConfirm={async () => {
            try {
              await api.del(`/api/v1/sessions/${encodeURIComponent(drop.ip)}`);
              toast("ok", "Oturum düşürüldü");
              load();
            } catch (e) {
              toast("error", errText(e));
            }
          }}
        />
      )}
    </>
  );
}
