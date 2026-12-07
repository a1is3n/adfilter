import { useCallback, useEffect, useState } from "react";
import { api, type Alert, type NodeStatus, type SystemStatus } from "../api";
import { fmtBytes, fmtDateTime, fmtNum, fmtRelative, intervalText } from "../format";
import { Badge, Empty, ErrorBox, PageHeader, Spinner, errText } from "../ui";

const severity: Record<string, { color: "red" | "amber" | "blue"; text: string }> = {
  critical: { color: "red", text: "Kritik" },
  warning: { color: "amber", text: "Uyarı" },
  info: { color: "blue", text: "Bilgi" },
};

// Sistem durumu: düğümler, acil durum dönemleri, dizin, liste güncellemeleri,
// ClickHouse ve disk tamponu, sertifikalar ve uyarılar. 15 sn'de bir yenilenir.
export default function Status() {
  const [st, setSt] = useState<SystemStatus | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([api.get<SystemStatus>("/api/v1/status"), api.get<Alert[]>("/api/v1/alerts")]);
      setSt(s);
      setAlerts(a);
      setError("");
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
    const t = setInterval(load, 15_000);
    return () => clearInterval(t);
  }, [load]);

  if (!st) return error ? <ErrorBox error={error} /> : <Spinner />;
  const open = alerts.filter((a) => !a.resolved_at);
  const resolved = alerts.filter((a) => a.resolved_at);

  return (
    <>
      <PageHeader
        title="Sistem durumu"
        description={`Durum sürümü ${st.state_version} · API ${fmtRelative(st.started_at)} başladı · ${fmtDateTime(st.generated_at)}`}
      />
      <ErrorBox error={error} />

      <section className="card mb-6">
        <h2 className="border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">
          Uyarılar {open.length > 0 && <Badge color="red">{open.length} açık</Badge>}
        </h2>
        {alerts.length === 0 ? (
          <Empty>Son 7 günde uyarı yok</Empty>
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {[...open, ...resolved].map((a) => (
              <li key={a.key + a.first_seen} className="px-4 py-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  {a.resolved_at ? <Badge color="green">Düzeldi</Badge> : <Badge color={severity[a.severity]?.color ?? "amber"}>{severity[a.severity]?.text}</Badge>}
                  <span className="font-medium">{a.title}</span>
                  <span className="ml-auto text-xs text-slate-500">
                    {fmtDateTime(a.first_seen)}
                    {a.resolved_at ? ` – ${fmtDateTime(a.resolved_at)}` : ""}
                    {a.notified_at ? " · e-posta gönderildi" : ""}
                  </span>
                </div>
                {!a.resolved_at && <p className="mt-1 text-slate-600 dark:text-slate-400">{a.detail}</p>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card mb-6 overflow-x-auto">
        <h2 className="border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">DNS düğümleri</h2>
        {st.nodes.length === 0 ? (
          <Empty>Kayıtlı düğüm yok</Empty>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-slate-500">
              <tr>
                <th className="px-4 py-2 font-medium">Düğüm</th>
                <th className="px-2 py-2 font-medium">Bağlantı</th>
                <th className="px-2 py-2 font-medium">Snapshot</th>
                <th className="px-2 py-2 font-medium">Sorgu logları</th>
                <th className="px-2 py-2 font-medium">Disk tamponu</th>
                <th className="px-4 py-2 font-medium">Acil durum</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {st.nodes.map((n) => (
                <NodeRow key={n.id} n={n} stateVersion={st.state_version} />
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="mb-6 grid grid-cols-1 gap-6 xl:grid-cols-3">
        <section className="card p-4">
          <h2 className="mb-3 text-sm font-semibold">Dizin (LDAP) ve Kerberos</h2>
          {!st.directory ? (
            <p className="text-sm text-slate-500">AD yapılandırılmamış.</p>
          ) : (
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-sm">
              <dt className="text-slate-500">Durum</dt>
              <dd>{st.directory.ok ? <Badge color="green">Bağlı</Badge> : <Badge color="red">Ulaşılamıyor</Badge>}</dd>
              <dt className="text-slate-500">Adres</dt>
              <dd className="font-mono text-xs">{st.directory.url}</dd>
              {st.directory.last_ok && (
                <>
                  <dt className="text-slate-500">Son başarılı</dt>
                  <dd>{fmtRelative(st.directory.last_ok)}</dd>
                </>
              )}
              {(st.directory.error || st.directory.last_error) && (
                <>
                  <dt className="text-slate-500">Hata</dt>
                  <dd className="text-red-700 dark:text-red-400">{st.directory.error || st.directory.last_error}</dd>
                </>
              )}
              <dt className="text-slate-500">Keytab KVNO</dt>
              <dd>
                {st.directory.keytab_kvno || "–"} {st.directory.ad_kvno > 0 && <>/ AD: {st.directory.ad_kvno}</>}{" "}
                {st.directory.ad_kvno > 0 && st.directory.ad_kvno !== st.directory.keytab_kvno && <Badge color="red">Uyuşmuyor</Badge>}
              </dd>
              {st.directory.keytab_error && (
                <>
                  <dt className="text-slate-500">Keytab</dt>
                  <dd className="text-red-700 dark:text-red-400">{st.directory.keytab_error}</dd>
                </>
              )}
              <dt className="text-slate-500">Çözülemeyen bilet</dt>
              <dd>{st.directory.decrypt_failures_10m} (son 10 dk)</dd>
            </dl>
          )}
        </section>
        <section className="card p-4">
          <h2 className="mb-3 text-sm font-semibold">ClickHouse ve Graylog</h2>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-sm">
            <dt className="text-slate-500">ClickHouse</dt>
            <dd>
              {!st.clickhouse.configured ? (
                <Badge>Yapılandırılmamış</Badge>
              ) : st.clickhouse.ok ? (
                <Badge color="green">Erişilebilir</Badge>
              ) : (
                <Badge color="red">Ulaşılamıyor</Badge>
              )}
            </dd>
            {st.clickhouse.error && (
              <>
                <dt className="text-slate-500">Hata</dt>
                <dd className="text-red-700 dark:text-red-400">{st.clickhouse.error}</dd>
              </>
            )}
            <dt className="text-slate-500">Graylog</dt>
            <dd>{st.gelf.address ? <span className="font-mono text-xs">{st.gelf.address}{st.gelf.tls ? " (TLS)" : ""}</span> : <Badge>Kapalı</Badge>}</dd>
            <dt className="text-slate-500">Düşürülen</dt>
            <dd>{fmtNum(st.gelf.dropped)} log (API)</dd>
          </dl>
        </section>
        <section className="card p-4">
          <h2 className="mb-3 text-sm font-semibold">Sertifikalar</h2>
          <ul className="flex flex-col gap-2 text-sm">
            {st.certificates.map((c) => (
              <li key={c.name}>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">{c.name}</span>
                  {c.error ? (
                    <Badge color="red">Okunamadı</Badge>
                  ) : (
                    <Badge color={c.days_left < 7 ? "red" : c.days_left < 30 ? "amber" : "green"}>{c.days_left} gün</Badge>
                  )}
                </div>
                <div className="text-xs text-slate-500">
                  {c.error || `${c.subject} · ${c.not_after ? fmtDateTime(c.not_after) : ""}`}
                </div>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section className="card overflow-x-auto">
        <h2 className="border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">Liste güncellemeleri</h2>
        <table className="w-full text-sm">
          <thead className="text-left text-xs text-slate-500">
            <tr>
              <th className="px-4 py-2 font-medium">Kategori</th>
              <th className="px-2 py-2 font-medium">Durum</th>
              <th className="px-2 py-2 text-right font-medium">Domain</th>
              <th className="px-2 py-2 font-medium">Son başarılı</th>
              <th className="px-2 py-2 font-medium">Aralık</th>
              <th className="px-4 py-2 font-medium">Son hata</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {st.sources.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-2 font-medium">{s.category}</td>
                <td className="px-2 py-2">
                  {!s.enabled ? (
                    <Badge>Kapalı</Badge>
                  ) : s.status === "ok" ? (
                    <Badge color="green">Güncel</Badge>
                  ) : s.status === "pending" ? (
                    <Badge color="amber">Onay bekliyor</Badge>
                  ) : s.status === "error" ? (
                    <Badge color="red">Hata{s.fail_count > 1 ? ` ×${s.fail_count}` : ""}</Badge>
                  ) : (
                    <Badge>Yeni</Badge>
                  )}
                </td>
                <td className="px-2 py-2 text-right tabular-nums">{fmtNum(s.domain_count)}</td>
                <td className="px-2 py-2 text-xs text-slate-500">{s.last_success_at ? fmtRelative(s.last_success_at) : "–"}</td>
                <td className="px-2 py-2 text-xs text-slate-500">{intervalText(s.interval_seconds)}</td>
                <td className="max-w-xs truncate px-4 py-2 text-xs text-red-700 dark:text-red-400" title={s.last_error}>
                  {s.status === "pending" ? s.pending_reason : s.last_error}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}

function NodeRow({ n, stateVersion }: { n: NodeStatus; stateVersion: number }) {
  const r = n.report?.report;
  const log = r?.log;
  const eps = r?.emergency ?? [];
  const last = eps[eps.length - 1];
  const spoolPct = log && log.spool_max ? (100 * log.spool_bytes) / log.spool_max : 0;
  return (
    <tr className="align-top">
      <td className="px-4 py-2.5">
        <div className="font-medium">{n.name}</div>
        <div className="font-mono text-xs text-slate-500">
          {n.last_addr}
          {r?.node && r.node !== n.name ? ` · ${r.node}` : ""}
        </div>
      </td>
      <td className="px-2 py-2.5">
        {n.connected ? <Badge color="green">Bağlı</Badge> : <Badge color="red">Kopuk</Badge>}
        <div className="mt-0.5 text-xs text-slate-500">{n.last_seen_at ? fmtRelative(n.last_seen_at) : "hiç bağlanmadı"}</div>
      </td>
      <td className="px-2 py-2.5 tabular-nums">
        {r ? r.version : n.last_version}
        {(r ? r.version : n.last_version) < stateVersion && <span className="text-xs text-slate-500"> / {stateVersion}</span>}
        {r && r.missing_lists > 0 && (
          <div className="text-xs text-amber-700 dark:text-amber-400">{r.missing_lists} liste eksik</div>
        )}
      </td>
      <td className="px-2 py-2.5 text-xs">
        {!r ? (
          <span className="text-slate-400">rapor yok</span>
        ) : !log ? (
          <span className="text-slate-400">kapalı</span>
        ) : (
          <>
            {log.writing ? <Badge color="green">Yazıyor</Badge> : <Badge color="red">Yazamıyor</Badge>}
            <div className="mt-0.5 text-slate-500">
              kuyruk {fmtNum(log.queue_len)} / {fmtNum(log.queue_cap)} · düşürülen {fmtNum(log.dropped)}
            </div>
            {!log.writing && log.last_error && <div className="max-w-xs truncate text-red-700 dark:text-red-400" title={log.last_error}>{log.last_error}</div>}
          </>
        )}
        {n.report_stale && <div className="text-amber-700 dark:text-amber-400">rapor eski ({fmtRelative(n.report!.received_at)})</div>}
      </td>
      <td className="px-2 py-2.5 text-xs">
        {log?.spool_enabled ? (
          <>
            <div className="mb-1 h-1.5 w-32 rounded-full bg-slate-100 dark:bg-slate-800">
              <div
                className={`h-1.5 rounded-full ${spoolPct > 50 ? "bg-red-500" : spoolPct > 10 ? "bg-amber-500" : "bg-teal-500"}`}
                style={{ width: `${Math.min(100, Math.max(spoolPct, log.spool_bytes ? 2 : 0))}%` }}
              />
            </div>
            {fmtBytes(log.spool_bytes)} / {fmtBytes(log.spool_max)}
          </>
        ) : (
          <span className="text-slate-400">–</span>
        )}
      </td>
      <td className="px-4 py-2.5 text-xs">
        {!last ? (
          <span className="text-slate-400">yok</span>
        ) : (
          <>
            {last.end ? <Badge color="amber">Son: {fmtDateTime(last.start)}</Badge> : <Badge color="red">Sürüyor</Badge>}
            {last.end && <div className="mt-0.5 text-slate-500">{Math.round((new Date(last.end).getTime() - new Date(last.start).getTime()) / 60000)} dk sürdü</div>}
          </>
        )}
      </td>
    </tr>
  );
}
