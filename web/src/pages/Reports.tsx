import { useEffect, useState } from "react";
import { ApiError, api, type CategoryCount, type DomainCount, type GroupCount, type UserCount } from "../api";
import { useAuth } from "../auth";
import { fmtDateTime, fmtNum, fromLocalInput, personText, ranges, toLocalInput } from "../format";
import { Empty, ErrorBox, Icon, PageHeader, RangePicker, Spinner, errText } from "../ui";

type Kind = "categories" | "groups" | "domains" | "users";

const kinds: { key: Kind; label: string; logs?: boolean }[] = [
  { key: "categories", label: "Kategoriler" },
  { key: "groups", label: "Gruplar" },
  { key: "domains", label: "Engellenen domainler" },
  { key: "users", label: "Kullanıcılar", logs: true },
];

interface ReportData {
  kind: Kind;
  title: string;
  from: string;
  to: string;
  items: unknown[];
}

// Raporlar: saatlik özetlerden kategori, grup, domain ve (log yetkisiyle)
// kullanıcı bazında tablolar ve Excel uyumlu CSV.
export default function Reports() {
  const { can } = useAuth();
  const [kind, setKind] = useState<Kind>("categories");
  const [range, setRange] = useState("7d");
  const [custom, setCustom] = useState({ from: toLocalInput(new Date(Date.now() - 7 * 86400_000)), to: toLocalInput(new Date()) });
  const [data, setData] = useState<ReportData | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const query =
    range === "custom"
      ? new URLSearchParams({ from: fromLocalInput(custom.from), to: fromLocalInput(custom.to) }).toString()
      : `range=${range}`;

  useEffect(() => {
    let stop = false;
    setLoading(true);
    setError("");
    api
      .get<ReportData>(`/api/v1/reports/${kind}?${query}`)
      .then((d) => !stop && setData(d))
      .catch((e) => {
        if (stop) return;
        setData(null);
        setError(e instanceof ApiError && e.status === 503 ? "Sorgu logları yapılandırılmamış (ClickHouse)." : errText(e));
      })
      .finally(() => !stop && setLoading(false));
    return () => {
      stop = true;
    };
  }, [kind, query]);

  return (
    <>
      <PageHeader title="Raporlar" description="Saatlik özetlerden; ham loglar kullanılmaz.">
        <a className="btn-secondary" href={`/api/v1/reports/${kind}?${query}&format=csv`} download>
          <Icon name="download" /> CSV indir
        </a>
      </PageHeader>

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap gap-1 rounded-md border border-slate-200 bg-white p-0.5 dark:border-slate-700 dark:bg-slate-900" role="tablist">
          {kinds
            .filter((k) => !k.logs || can("logs"))
            .map((k) => (
              <button
                key={k.key}
                role="tab"
                aria-selected={kind === k.key}
                className={`rounded px-3 py-1 text-sm ${
                  kind === k.key ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900" : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                }`}
                onClick={() => setKind(k.key)}
              >
                {k.label}
              </button>
            ))}
        </div>
        <RangePicker value={range} onChange={setRange} options={[...ranges, ["custom", "Özel"]]} />
        {range === "custom" && (
          <div className="flex items-center gap-2 text-sm">
            <input type="datetime-local" value={custom.from} onChange={(e) => setCustom({ ...custom, from: e.target.value })} />
            <span>–</span>
            <input type="datetime-local" value={custom.to} onChange={(e) => setCustom({ ...custom, to: e.target.value })} />
          </div>
        )}
      </div>

      {kind === "users" && (
        <p className="mb-4 rounded-md bg-amber-50 p-2.5 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
          Kullanıcı raporu kişisel veri içerir (KVKK). Her görüntüleme ve indirme denetim kaydına yazılır.
        </p>
      )}
      <ErrorBox error={error} />
      {loading && !data ? <Spinner /> : data && <ReportTable data={data} />}
      <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
        CSV dosyaları Excel'de doğrudan açılır (UTF-8, ";" ayırıcı, ondalık virgül). Grup, sorgu anında politikayı belirleyen gruptur;
        boş grup oturumu olmayan veya grup kuralına uymayan sorgulardır.
      </p>
    </>
  );
}

function ReportTable({ data }: { data: ReportData }) {
  const head = (cols: string[], right: number[]) => (
    <thead className="border-b border-slate-200 text-left text-xs text-slate-500 dark:border-slate-800">
      <tr>
        {cols.map((c, i) => (
          <th key={c} className={`px-4 py-2 font-medium ${right.includes(i) ? "text-right" : ""}`}>
            {c}
          </th>
        ))}
      </tr>
    </thead>
  );
  const num = "px-4 py-2 text-right tabular-nums";
  const pct = (p: number) => "%" + p.toLocaleString("tr-TR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  let body;
  if (data.items.length === 0) return <div className="card"><Empty>Bu aralıkta kayıt yok</Empty></div>;
  switch (data.kind) {
    case "categories":
      body = (
        <>
          {head(["Kategori", "Engellenen sorgu", "Kullanıcı", "İstemci"], [1, 2, 3])}
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {(data.items as CategoryCount[]).map((r) => (
              <tr key={r.category}>
                <td className="px-4 py-2 font-medium">{r.category || "(kategorisiz)"}</td>
                <td className={num}>{fmtNum(r.blocked)}</td>
                <td className={num}>{fmtNum(r.users)}</td>
                <td className={num}>{fmtNum(r.clients)}</td>
              </tr>
            ))}
          </tbody>
        </>
      );
      break;
    case "groups":
      body = (
        <>
          {head(["Grup", "Toplam sorgu", "Engellenen", "Oran", "Kullanıcı", "En çok engellenen"], [1, 2, 3, 4])}
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {(data.items as GroupCount[]).map((r) => (
              <tr key={r.group}>
                <td className="px-4 py-2 font-medium">{r.group || <span className="text-slate-400">(grup kuralı yok)</span>}</td>
                <td className={num}>{fmtNum(r.total)}</td>
                <td className={num}>{fmtNum(r.blocked)}</td>
                <td className={num}>{pct(r.blocked_pct)}</td>
                <td className={num}>{fmtNum(r.users)}</td>
                <td className="px-4 py-2 text-slate-500">{r.top_category}</td>
              </tr>
            ))}
          </tbody>
        </>
      );
      break;
    case "domains":
      body = (
        <>
          {head(["Domain", "Kategori", "Engellenen sorgu", "Kullanıcı", "İstemci"], [2, 3, 4])}
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {(data.items as DomainCount[]).map((r) => (
              <tr key={r.domain + r.category}>
                <td className="max-w-md truncate px-4 py-2 font-mono text-xs" title={r.domain}>
                  {r.domain}
                </td>
                <td className="px-4 py-2 text-slate-500">{r.category}</td>
                <td className={num}>{fmtNum(r.blocked)}</td>
                <td className={num}>{fmtNum(r.users)}</td>
                <td className={num}>{fmtNum(r.clients)}</td>
              </tr>
            ))}
          </tbody>
        </>
      );
      break;
    case "users":
      body = (
        <>
          {head(["Kullanıcı", "Grup", "Toplam sorgu", "Engellenen", "Oran", "IP", "En çok engellenen"], [2, 3, 4, 5])}
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {(data.items as UserCount[]).map((r) => (
              <tr key={r.person || r.username}>
                <td className="px-4 py-2 font-medium">{personText(r)}</td>
                <td className="px-4 py-2 text-slate-500">{r.group || "–"}</td>
                <td className={num}>{fmtNum(r.total)}</td>
                <td className={num}>{fmtNum(r.blocked)}</td>
                <td className={num}>{pct(r.blocked_pct)}</td>
                <td className={num}>{fmtNum(r.clients)}</td>
                <td className="px-4 py-2 text-slate-500">{r.top_category}</td>
              </tr>
            ))}
          </tbody>
        </>
      );
  }
  return (
    <div className="card overflow-x-auto">
      <div className="border-b border-slate-200 px-4 py-2 text-xs text-slate-500 dark:border-slate-800">
        {data.title} · {fmtDateTime(data.from)} – {fmtDateTime(data.to)} · {fmtNum(data.items.length)} satır
      </div>
      <table className="w-full text-sm">{body}</table>
    </div>
  );
}
