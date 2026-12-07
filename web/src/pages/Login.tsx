import { useState, type FormEvent } from "react";
import { useAuth } from "../auth";
import { ErrorBox, Icon, errText } from "../ui";

export default function Login() {
  const { login, sso, ssoError } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [ssoBusy, setSsoBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await login(username, password);
    } catch (err) {
      setError(errText(err));
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <img src="/favicon.svg" alt="" className="h-12 w-12" />
          <div>
            <h1 className="text-xl font-semibold">DNS Filtresi</h1>
            <p className="text-sm text-slate-500 dark:text-slate-400">Yönetim paneli</p>
          </div>
        </div>
        <div className="card p-6">
          <ErrorBox error={error || ssoError} />
          <form onSubmit={submit} className="flex flex-col gap-4">
            <div>
              <label className="field-label" htmlFor="username">
                Kullanıcı adı
              </label>
              <input
                id="username"
                className="w-full"
                autoComplete="username"
                autoFocus
                placeholder="ahmet veya ahmet@example.internal"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="field-label" htmlFor="password">
                Parola
              </label>
              <input
                id="password"
                type="password"
                className="w-full"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>
            <button className="btn-primary w-full py-2" disabled={busy || !username || !password}>
              {busy ? "Giriş yapılıyor…" : "Giriş yap"}
            </button>
          </form>
          <div className="my-4 flex items-center gap-3 text-xs text-slate-400">
            <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
            veya
            <div className="h-px flex-1 bg-slate-200 dark:bg-slate-800" />
          </div>
          <button
            className="btn-secondary w-full py-2"
            disabled={ssoBusy}
            onClick={async () => {
              setSsoBusy(true);
              setError("");
              if (!(await sso()) && !ssoError) {
                setError("Windows oturumuyla giriş yapılamadı. Tarayıcınız bu siteyi Yerel İntranet bölgesinde görmüyor olabilir; kullanıcı adı ve parolanızla giriş yapın.");
              }
              setSsoBusy(false);
            }}
          >
            <Icon name="windows" />
            Windows oturumuyla giriş
          </button>
        </div>
        <p className="mt-4 text-center text-xs text-slate-500 dark:text-slate-400">
          Active Directory hesabınızla giriş yapın. Erişim, DNSFilter yönetim gruplarına üyeliğe göre verilir.
        </p>
      </div>
    </div>
  );
}
