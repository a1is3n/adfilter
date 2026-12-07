import { useEffect, useState } from "react";
import { ApiError, api, type Dashboard as DashboardData, type Point, type Session, type SystemStatus } from "../api";
import { useAuth } from "../auth";
import { navigate } from "../router";
import { fmtBucket, fmtNum, fmtPct, fmtRelative, personText, ranges } from "../format";
import { Empty, ErrorBox, Icon, PageHeader, RangePicker, Spinner, errText } from "../ui";

// Dashboard: toplamlar, zaman serisi, kategori dağılımı ve en çok engellenen
// domainler herkese; kullanıcı adı içeren bölümler (en aktif kullanıcılar,
// son oturumlar) yalnızca log yetkisine görünür.
export default function Dashboard() {
  const { can } = useAuth();
  const [range, setRange] = useState(() => sessionStorage.getItem("dashboard.range") || "24h");
  const [data, setData] = useState<DashboardData | null>(null);
  const [statsErr, setStatsErr] = useState("");
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [sessions, setSessions] = useState<Session[] | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    try {
      sessionStorage.setItem("dashboard.range", range);
    } catch {
      /* depolama kapalı */
    }
    let stop = false;
    setLoading(true);
    (async () => {
      const [d, st, ss] = await Promise.allSettled([
        api.get<DashboardData>(`/api/v1/dashboard?range=${range}`),
        api.get<SystemStatus>("/api/v1/status"),
        // Oturum listesi kullanıcı adı içerir: yalnızca log yetkisiyle.
        can("logs") ? api.get<Session[]>("/api/v1/sessions") : Promise.reject(new Error("yetki yok")),
      ]);
      if (stop) return;
      if (d.status === "fulfilled") {
        setData(d.value);
        setStatsErr("");
      } else {
        setData(null);
        const e = d.reason;
        setStatsErr(e instanceof ApiError && e.status === 503 ? "Sorgu logları yapılandırılmamış (ClickHouse); istatistikler gösterilemiyor." : errText(e));
      }
      setStatus(st.status === "fulfilled" ? st.value : null);
      setSessions(ss.status === "fulfilled" ? ss.value : null);
      setLoading(false);
    })();
    return () => {
      stop = true;
    };
  }, [range, can]);

  const nodes = status?.nodes ?? [];
  const up = nodes.filter((n) => n.connected).length;
  const openAlerts = status?.alerts.length ?? 0;
  const t = data?.totals;

  return (
    <>
      <PageHeader title="Dashboard" description="Sorgu trafiği ve engellemeler">
        <RangePicker value={range} onChange={setRange} options={ranges} />
      </PageHeader>
      {statsErr && <ErrorBox error={statsErr} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat icon="chart" label="Toplam sorgu" value={t ? fmtNum(t.total) : "–"} sub={t ? `ort. ${t.avg_latency_ms.toLocaleString("tr-TR", { maximumFractionDigits: 1 })} ms` : ""} />
        <Stat icon="shield" label="Engellenen" value={t ? fmtNum(t.blocked) : "–"} sub={t ? fmtPct(t.blocked, t.total) : ""} tone="red" />
        <Stat icon="sessions" label="Kullanıcı / istemci" value={t ? `${fmtNum(t.users)} / ${fmtNum(t.clients)}` : "–"} sub={status ? `${status.active_sessions} aktif oturum` : ""} />
        <Stat
          icon="pulse"
          label="DNS düğümleri"
          value={status ? `${up} / ${nodes.length}` : "–"}
          sub={openAlerts ? `${openAlerts} açık uyarı` : status ? "uyarı yok" : ""}
          tone={openAlerts || (status && up < nodes.length) ? "amber" : undefined}
          onClick={() => navigate("/durum")}
        />
      </div>

      {loading && !data ? (
        <Spinner />
      ) : (
        data && (
          <>
            <section className="card mt-6 p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold">Sorgular ({data.bucket === "hour" ? "saatlik" : "günlük"})</h2>
                <div className="flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
                  <span className="flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-sm bg-teal-500" /> İzin verilen
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-sm bg-red-500" /> Engellenen
                  </span>
                </div>
              </div>
              <SeriesChart points={data.series} bucket={data.bucket} />
            </section>

            <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-2">
              <section className="card">
                <h2 className="border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">Kategori dağılımı (engellenen)</h2>
                <CategoryBars items={data.categories} />
              </section>
              <section className="card">
                <h2 className="border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">En çok engellenen domainler</h2>
                {data.top_blocked.length === 0 ? (
                  <Empty>Bu aralıkta engellenen sorgu yok</Empty>
                ) : (
                  <table className="w-full text-sm">
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                      {data.top_blocked.map((d) => (
                        <tr key={d.domain + d.category}>
                          <td className="max-w-0 truncate px-4 py-2 font-mono text-xs" title={d.domain}>
                            {d.domain}
                          </td>
                          <td className="px-2 py-2 text-xs text-slate-500">{d.category}</td>
                          <td className="px-4 py-2 text-right tabular-nums">{fmtNum(d.blocked)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </section>
            </div>
          </>
        )
      )}

      {can("logs") && (
        <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-2">
          {data?.top_users && (
            <section className="card">
              <h2 className="flex items-center justify-between border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">
                En aktif kullanıcılar
                <span className="text-xs font-normal text-slate-500">Görüntüleme denetim kaydına yazılır</span>
              </h2>
              {data.top_users.length === 0 ? (
                <Empty>Bu aralıkta oturumlu sorgu yok</Empty>
              ) : (
                <table className="w-full text-sm">
                  <thead className="text-left text-xs text-slate-500">
                    <tr>
                      <th className="px-4 py-2 font-medium">Kullanıcı</th>
                      <th className="px-2 py-2 font-medium">Grup</th>
                      <th className="px-2 py-2 text-right font-medium">Sorgu</th>
                      <th className="px-4 py-2 text-right font-medium">Engellenen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.top_users.map((u) => (
                      <tr key={u.person || u.username}>
                        <td className="px-4 py-2 font-medium">{personText(u)}</td>
                        <td className="px-2 py-2 text-xs text-slate-500">{u.group || "–"}</td>
                        <td className="px-2 py-2 text-right tabular-nums">{fmtNum(u.total)}</td>
                        <td className="px-4 py-2 text-right tabular-nums">
                          {fmtNum(u.blocked)} <span className="text-xs text-slate-500">{fmtPct(u.blocked, u.total)}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          )}
          {sessions && (
            <section className="card">
              <h2 className="border-b border-slate-200 px-4 py-3 text-sm font-semibold dark:border-slate-800">Son oturumlar</h2>
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {sessions.slice(0, 8).map((s) => (
                  <li key={s.ip} className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
                    <div>
                      <span className="font-medium">{personText(s)}</span>
                      <span className="ml-2 font-mono text-xs text-slate-500">{s.ip}</span>
                    </div>
                    <div className="text-right text-xs text-slate-500 dark:text-slate-400">
                      {s.policy_name} · {fmtRelative(s.last_seen)}
                    </div>
                  </li>
                ))}
                {sessions.length === 0 && <li className="px-4 py-6 text-center text-sm text-slate-500">Aktif oturum yok</li>}
              </ul>
            </section>
          )}
        </div>
      )}
    </>
  );
}

function Stat({
  icon,
  label,
  value,
  sub,
  tone,
  onClick,
}: {
  icon: string;
  label: string;
  value: string;
  sub?: string;
  tone?: "red" | "amber";
  onClick?: () => void;
}) {
  const color =
    tone === "red"
      ? "bg-red-50 text-red-700 dark:bg-red-950 dark:text-red-300"
      : tone === "amber"
        ? "bg-amber-50 text-amber-700 dark:bg-amber-950 dark:text-amber-300"
        : "bg-teal-50 text-teal-700 dark:bg-teal-950 dark:text-teal-300";
  return (
    <button className="card flex items-center gap-4 p-4 text-left transition-shadow enabled:hover:shadow-md" disabled={!onClick} onClick={onClick}>
      <div className={`rounded-lg p-2.5 ${color}`}>
        <Icon name={icon} className="h-5 w-5" />
      </div>
      <div className="min-w-0">
        <div className="truncate text-2xl font-semibold tabular-nums">{value}</div>
        <div className="text-sm text-slate-500 dark:text-slate-400">
          {label}
          {sub ? ` · ${sub}` : ""}
        </div>
      </div>
    </button>
  );
}

// Yığılmış çubuk grafik: izin verilen (alt) + engellenen (üst).
function SeriesChart({ points, bucket }: { points: Point[]; bucket: "hour" | "day" }) {
  const [hover, setHover] = useState<number | null>(null);
  if (points.length === 0) return <Empty>Veri yok</Empty>;
  const W = 1000;
  const H = 220;
  const pad = { l: 48, r: 8, t: 8, b: 24 };
  const max = Math.max(1, ...points.map((p) => p.total));
  const nice = niceMax(max);
  const bw = (W - pad.l - pad.r) / points.length;
  const y = (v: number) => pad.t + (H - pad.t - pad.b) * (1 - v / nice);
  const every = Math.ceil(points.length / 12);
  const h = hover !== null ? points[hover] : null;
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="h-56 w-full" preserveAspectRatio="none" role="img" aria-label="Sorgu zaman serisi">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}>
            <line x1={pad.l} x2={W - pad.r} y1={y(nice * f)} y2={y(nice * f)} className="stroke-slate-200 dark:stroke-slate-800" strokeWidth={1} />
            <text x={pad.l - 6} y={y(nice * f) + 4} textAnchor="end" className="fill-slate-400 text-[11px]">
              {compact(nice * f)}
            </text>
          </g>
        ))}
        {points.map((p, i) => {
          const x = pad.l + i * bw + bw * 0.12;
          const w = bw * 0.76;
          const allowed = p.total - p.blocked;
          return (
            <g key={p.t} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
              <rect x={pad.l + i * bw} y={pad.t} width={bw} height={H - pad.t - pad.b} fill="transparent" />
              <rect x={x} y={y(allowed)} width={w} height={y(0) - y(allowed)} className="fill-teal-500" opacity={hover === i ? 1 : 0.85} />
              <rect x={x} y={y(p.total)} width={w} height={y(allowed) - y(p.total)} className="fill-red-500" opacity={hover === i ? 1 : 0.85} />
              {i % every === 0 && (
                <text x={pad.l + i * bw + bw / 2} y={H - 6} textAnchor="middle" className="fill-slate-400 text-[11px]">
                  {fmtBucket(p.t, bucket)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      {h && (
        <div className="pointer-events-none absolute top-2 right-2 rounded-md bg-slate-900/90 px-3 py-2 text-xs text-white shadow">
          <div className="font-medium">{new Date(h.t).toLocaleString("tr-TR", { timeZone: "Europe/Istanbul" })}</div>
          <div>Toplam: {fmtNum(h.total)}</div>
          <div>
            Engellenen: {fmtNum(h.blocked)} ({fmtPct(h.blocked, h.total)})
          </div>
        </div>
      )}
    </div>
  );
}

function niceMax(v: number): number {
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function compact(v: number): string {
  return new Intl.NumberFormat("tr-TR", { notation: "compact", maximumFractionDigits: 1 }).format(v);
}

function CategoryBars({ items }: { items: { category: string; blocked: number; users: number }[] }) {
  if (items.length === 0) return <Empty>Bu aralıkta engellenen sorgu yok</Empty>;
  const top = items.slice(0, 12);
  const max = Math.max(...top.map((c) => c.blocked));
  const total = items.reduce((a, c) => a + c.blocked, 0);
  return (
    <ul className="flex flex-col gap-2.5 px-4 py-3">
      {top.map((c) => (
        <li key={c.category}>
          <div className="mb-1 flex justify-between text-sm">
            <span className="font-medium">{c.category || "(kategorisiz)"}</span>
            <span className="tabular-nums text-slate-500">
              {fmtNum(c.blocked)} · {fmtPct(c.blocked, total)}
            </span>
          </div>
          <div className="h-2 rounded-full bg-slate-100 dark:bg-slate-800">
            <div className="h-2 rounded-full bg-red-500" style={{ width: `${Math.max(1, (100 * c.blocked) / max)}%` }} />
          </div>
        </li>
      ))}
      {items.length > top.length && <li className="text-xs text-slate-500">ve {items.length - top.length} kategori daha (Raporlar)</li>}
    </ul>
  );
}
