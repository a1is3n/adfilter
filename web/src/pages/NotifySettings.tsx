import { useCallback, useEffect, useState } from "react";
import { api, request, type Notify } from "../api";
import { useAuth } from "../auth";
import { fmtDateTime, weekdayNames } from "../format";
import { Confirm, ErrorBox, Field, Icon, Spinner, errText, useToast } from "../ui";

const lines = (v: string[]) => v.join("\n");
const parseLines = (v: string) =>
  v
    .split(/[\n,;]/)
    .map((s) => s.trim())
    .filter(Boolean);

// E-posta (SMTP), uyarılar ve zamanlanmış rapor. SMTP parolası sunucudan hiç
// gelmez; boş bırakılırsa kayıtlı parola korunur.
export default function NotifySettings() {
  const toast = useToast();
  const { can } = useAuth();
  const canLogs = can("logs"); // kullanıcı raporu kullanıcı adı taşır (KVKK)
  const [n, setN] = useState<Notify | null>(null);
  const [etag, setEtag] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [alertTo, setAlertTo] = useState("");
  const [reportTo, setReportTo] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [confirmUsers, setConfirmUsers] = useState(false);

  const load = useCallback(async () => {
    try {
      const r = await request<Notify>("GET", "/api/v1/notify");
      setN(r.data);
      setEtag(r.etag);
      setAlertTo(lines(r.data.alert_recipients ?? []));
      setReportTo(lines(r.data.report.recipients ?? []));
      setPassword("");
      setClearPassword(false);
    } catch (e) {
      setError(errText(e));
    }
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  if (!n) return error ? <ErrorBox error={error} /> : <Spinner />;

  async function save(): Promise<boolean> {
    if (!n) return false;
    setBusy("save");
    setError("");
    try {
      const body: Record<string, unknown> = {
        smtp: n.smtp,
        alerts_enabled: n.alerts_enabled,
        alert_recipients: parseLines(alertTo),
        report: { ...n.report, recipients: parseLines(reportTo) },
      };
      if (password || clearPassword) body.smtp_password = clearPassword ? "" : password;
      const r = await request<Notify>("PUT", "/api/v1/notify", body, etag ? { "If-Match": etag } : {});
      setN(r.data);
      setEtag(r.etag);
      setPassword("");
      setClearPassword(false);
      toast("ok", "E-posta ayarları kaydedildi");
      return true;
    } catch (e) {
      setError(errText(e));
      return false;
    } finally {
      setBusy("");
    }
  }

  async function action(path: string, what: string) {
    setBusy(path);
    setError("");
    try {
      const r = await api.post<{ sent_to: string[] }>(path);
      toast("ok", `${what} gönderildi: ${r.sent_to.join(", ")}`);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy("");
    }
  }

  const s = n.smtp;
  const set = (p: Partial<Notify["smtp"]>) => setN({ ...n, smtp: { ...s, ...p } });
  const rep = n.report;
  const setRep = (p: Partial<Notify["report"]>) => setN({ ...n, report: { ...rep, ...p } });

  return (
    <section className="card mt-6 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-semibold">E-posta: uyarılar ve raporlar</h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Bu ayarlar DNS düğümlerine gönderilmez. Test ve rapor düğmeleri kayıtlı ayarları kullanır; önce kaydedin.
          </p>
        </div>
        <button className="btn-primary" onClick={save} disabled={!!busy}>
          E-posta ayarlarını kaydet
        </button>
      </div>
      <ErrorBox error={error} />
      {n.smtp_password_error && <ErrorBox error={`${n.smtp_password_error}. Parolayı yeniden girin.`} />}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="flex flex-col gap-3">
          <h3 className="text-sm font-semibold">SMTP sunucusu</h3>
          <div className="grid grid-cols-3 gap-3">
            <Field label="Sunucu" className="col-span-2">
              <input className="w-full" placeholder="smtp.example.com" value={s.host} onChange={(e) => set({ host: e.target.value })} />
            </Field>
            <Field label="Port">
              <input type="number" className="w-full" min={1} max={65535} value={s.port} onChange={(e) => set({ port: Number(e.target.value) })} />
            </Field>
          </div>
          <Field label="Güvenlik">
            <select
              className="w-full"
              value={s.security}
              onChange={(e) => {
                const security = e.target.value as Notify["smtp"]["security"];
                set({ security, port: security === "tls" ? 465 : security === "starttls" ? 587 : 25 });
              }}
            >
              <option value="starttls">STARTTLS (587)</option>
              <option value="tls">TLS (465)</option>
              <option value="none">Şifresiz (yalnızca kimlik doğrulamasız iç röle)</option>
            </select>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Kullanıcı">
              <input className="w-full" autoComplete="off" value={s.username} onChange={(e) => set({ username: e.target.value })} />
            </Field>
            <Field label="Parola">
              <input
                className="w-full"
                type="password"
                autoComplete="new-password"
                placeholder={n.smtp_password_set && !clearPassword ? "•••••••• (kayıtlı)" : ""}
                value={password}
                disabled={clearPassword}
                onChange={(e) => setPassword(e.target.value)}
              />
            </Field>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            IP bazlı relay için kullanıcı adı ve parolayı boş bırakın. Parola anahtar dosyasıyla şifrelenip saklanır.
          </p>
          {n.smtp_password_set && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={clearPassword} onChange={(e) => setClearPassword(e.target.checked)} />
              Kayıtlı parolayı sil
            </label>
          )}
          <Field label="Gönderen">
            <input className="w-full" placeholder="DNS Filtresi <adfilter@example.com>" value={s.from} onChange={(e) => set({ from: e.target.value })} />
          </Field>
          <button className="btn-secondary self-start" disabled={!!busy} onClick={() => action("/api/v1/notify/test", "Test e-postası")}>
            <Icon name="mail" /> Test e-postası gönder
          </button>
        </div>

        <div className="flex flex-col gap-3">
          <h3 className="text-sm font-semibold">Uyarılar</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={n.alerts_enabled} onChange={(e) => setN({ ...n, alerts_enabled: e.target.checked })} />
            E-posta uyarılarını gönder
          </label>
          <Field label="Alıcılar (satır başına bir adres)">
            <textarea className="h-24 w-full font-mono text-sm" value={alertTo} onChange={(e) => setAlertTo(e.target.value)} />
          </Field>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            DNS düğümü bağlantısı, acil durum modu, dizin (LDAP), liste güncellemesi, ClickHouse ve disk tamponu, sertifika ve keytab
            sorunları. Her sorun bir kez bildirilir; düzelince "düzeldi" e-postası gider. Ayrıntılar: Sistem durumu.
          </p>
        </div>

        <div className="flex flex-col gap-3">
          <h3 className="text-sm font-semibold">Zamanlanmış rapor</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={rep.enabled} onChange={(e) => setRep({ enabled: e.target.checked })} />
            Raporu gönder
          </label>
          <div className="grid grid-cols-3 gap-3">
            <Field label="Dönem">
              <select className="w-full" value={rep.period} onChange={(e) => setRep({ period: e.target.value as "weekly" | "daily" })}>
                <option value="weekly">Haftalık</option>
                <option value="daily">Günlük</option>
              </select>
            </Field>
            <Field label="Gün">
              <select className="w-full" value={rep.weekday} disabled={rep.period === "daily"} onChange={(e) => setRep({ weekday: Number(e.target.value) })}>
                {weekdayNames.map((d, i) => (
                  <option key={d} value={i}>
                    {d}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Saat">
              <select className="w-full" value={rep.hour} onChange={(e) => setRep({ hour: Number(e.target.value) })}>
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={h}>
                    {String(h).padStart(2, "0")}:00
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label="Alıcılar (satır başına bir adres)">
            <textarea
              className="h-16 w-full font-mono text-sm"
              value={reportTo}
              disabled={rep.include_users && !canLogs}
              onChange={(e) => setReportTo(e.target.value)}
            />
          </Field>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={rep.include_users}
              disabled={!canLogs && !rep.include_users}
              onChange={(e) => (e.target.checked ? setConfirmUsers(true) : setRep({ include_users: false }))}
            />
            <span>
              Kullanıcı bazlı raporu ekle
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Varsayılan rapor kullanıcı adı içermez (grup, kategori, domain). Açılması ve kapanması denetim kaydına yazılır. Açmak ve
                açıkken alıcıları değiştirmek log yetkisi ister.
              </span>
            </span>
          </label>
          <div className="flex items-center gap-3">
            <button className="btn-secondary" disabled={!!busy} onClick={() => action("/api/v1/notify/report", "Rapor")}>
              <Icon name="report" /> Şimdi gönder
            </button>
            {n.report_last_sent && <span className="text-xs text-slate-500">Son: {fmtDateTime(n.report_last_sent)}</span>}
          </div>
        </div>
      </div>
      {confirmUsers && (
        <Confirm
          title="Kullanıcı bazlı rapor"
          message={
            <>
              Rapor e-postasına kullanıcı adlarını ve kullanıcı başına sorgu sayılarını içeren bir CSV eklenecek (kişisel veri, KVKK). Alıcıların
              bu veriyi görme yetkisi olduğundan emin olun. Değişiklik kaydedildiğinde denetim kaydına yazılır.
            </>
          }
          confirmText="Ekle"
          onConfirm={() => setRep({ include_users: true })}
          onClose={() => setConfirmUsers(false)}
        />
      )}
    </section>
  );
}
