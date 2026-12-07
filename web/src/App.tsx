import { useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { AuthProvider, useAuth } from "./auth";
import type { Perm } from "./api";
import { navigate, usePath } from "./router";
import { getTheme, setTheme, type Theme } from "./theme";
import { Icon, Spinner, ToastProvider } from "./ui";
import { permText } from "./format";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Reports from "./pages/Reports";
import Status from "./pages/Status";
import Rules from "./pages/Rules";
import Policies from "./pages/Policies";
import Lists from "./pages/Lists";
import Categories from "./pages/Categories";
import Sessions from "./pages/Sessions";
import QueryLog from "./pages/QueryLog";
import SettingsPage from "./pages/Settings";
import Audit from "./pages/Audit";

interface Route {
  path: string;
  label: string;
  icon: string;
  perm: Perm;
  page: () => ReactNode;
}

const routes: Route[] = [
  { path: "/", label: "Dashboard", icon: "home", perm: "view", page: () => <Dashboard /> },
  { path: "/raporlar", label: "Raporlar", icon: "report", perm: "view", page: () => <Reports /> },
  { path: "/kurallar", label: "Kurallar", icon: "rules", perm: "view", page: () => <Rules /> },
  { path: "/politikalar", label: "Politikalar", icon: "shield", perm: "view", page: () => <Policies /> },
  { path: "/listeler", label: "Listeler", icon: "lists", perm: "view", page: () => <Lists /> },
  { path: "/kategoriler", label: "Kategoriler", icon: "list", perm: "view", page: () => <Categories /> },
  { path: "/oturumlar", label: "Aktif oturumlar", icon: "sessions", perm: "logs", page: () => <Sessions /> },
  { path: "/durum", label: "Sistem durumu", icon: "pulse", perm: "view", page: () => <Status /> },
  { path: "/sorgu-logu", label: "Sorgu logu", icon: "logs", perm: "logs", page: () => <QueryLog /> },
  { path: "/denetim", label: "Denetim kaydı", icon: "audit", perm: "manage", page: () => <Audit /> },
  { path: "/ayarlar", label: "Ayarlar", icon: "settings", perm: "manage", page: () => <SettingsPage /> },
];

export default function App() {
  return (
    <AuthProvider>
      <ToastProvider>
        <Shell />
      </ToastProvider>
    </AuthProvider>
  );
}

function Shell() {
  const { me, loading, can } = useAuth();
  const path = usePath();
  if (loading) return <Spinner />;
  if (!me) return <Login />;

  const allowed = routes.filter((r) => can(r.perm));
  let route = allowed.find((r) => r.path === path);
  if (!route) {
    // İzinsiz veya bilinmeyen yol: kullanıcının açabildiği ilk sayfa.
    route = allowed[0];
    if (route && path !== route.path) queueMicrotask(() => navigate(route!.path));
  }
  const current = route?.path ?? "";
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-slate-200 bg-white md:flex dark:border-slate-800 dark:bg-slate-900">
        <NavContent routes={allowed} current={current} />
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar routes={allowed} current={current} />
        <main className="flex-1 px-4 py-6 md:px-6 lg:px-8">{route ? route.page() : null}</main>
      </div>
    </div>
  );
}

// Kenar menüsünün içeriği: masaüstünde sabit, md altında çekmecede.
function NavContent({ routes, current, onPick }: { routes: Route[]; current: string; onPick?: () => void }) {
  return (
    <>
      <div className="flex items-center gap-2.5 px-5 py-4">
        <img src="/favicon.svg" alt="" className="h-8 w-8" />
        <div className="min-w-0">
          <div className="text-sm font-semibold">DNS Filtresi</div>
          <div className="truncate text-xs text-slate-500 dark:text-slate-400">{location.hostname}</div>
        </div>
      </div>
      <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto px-3 py-2">
        {routes.map((r) => (
          <a
            key={r.path}
            href={r.path}
            aria-current={r.path === current ? "page" : undefined}
            onClick={(e) => {
              e.preventDefault();
              navigate(r.path);
              onPick?.();
            }}
            className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-sm ${
              r.path === current
                ? "bg-teal-50 font-medium text-teal-800 dark:bg-teal-950/60 dark:text-teal-300"
                : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            }`}
          >
            <Icon name={r.icon} />
            {r.label}
          </a>
        ))}
      </nav>
    </>
  );
}

// md altında menü düğmesiyle açılan çekmece. Sayfa seçilince, arka plana
// dokununca veya Esc ile kapanır.
function MobileNav({ routes, current }: { routes: Route[]; current: string }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    const close = () => setOpen(false);
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", close);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", close);
      document.body.style.overflow = overflow;
    };
  }, [open]);
  return (
    <>
      <button className="btn-ghost p-2 md:hidden" title="Menü" aria-label="Menü" aria-expanded={open} onClick={() => setOpen(true)}>
        <Icon name="menu" className="h-5 w-5" />
      </button>
      {/* Portal: header'ın backdrop-blur'u fixed öğeyi header'a hapsediyor. */}
      {open &&
        createPortal(
          <div className="fixed inset-0 z-40 md:hidden" role="dialog" aria-modal="true" aria-label="Menü">
            <div className="absolute inset-0 bg-slate-900/40" onClick={() => setOpen(false)} />
            <aside className="absolute inset-y-0 left-0 flex w-72 max-w-[85vw] flex-col border-r border-slate-200 bg-white shadow-xl dark:border-slate-800 dark:bg-slate-900">
              <button
                className="btn-ghost absolute top-3 right-3 p-2"
                title="Kapat"
                aria-label="Kapat"
                onClick={() => setOpen(false)}
              >
                <Icon name="x" />
              </button>
              <NavContent routes={routes} current={current} onPick={() => setOpen(false)} />
            </aside>
          </div>,
          document.body,
        )}
    </>
  );
}

function TopBar({ routes, current }: { routes: Route[]; current: string }) {
  const { me, logout } = useAuth();
  const [theme, setThemeState] = useState<Theme>(getTheme());
  const next: Record<Theme, Theme> = { system: "light", light: "dark", dark: "system" };
  const themeLabel: Record<Theme, string> = { system: "Sistem teması", light: "Açık tema", dark: "Koyu tema" };
  const themeIcon: Record<Theme, string> = { system: "monitor", light: "sun", dark: "moon" };
  if (!me) return null;
  return (
    <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-slate-200 bg-white/80 px-4 py-2.5 backdrop-blur md:px-6 lg:px-8 dark:border-slate-800 dark:bg-slate-900/80">
      <MobileNav routes={routes} current={current} />
      <div className="min-w-0 flex-1 truncate text-sm font-medium md:hidden">
        {routes.find((r) => r.path === current)?.label}
      </div>
      <div className="hidden flex-1 md:block" />
      <button
        className="btn-ghost p-2"
        title={themeLabel[theme]}
        aria-label={themeLabel[theme]}
        onClick={() => {
          const t = next[theme];
          setTheme(t);
          setThemeState(t);
        }}
      >
        <Icon name={themeIcon[theme]} />
      </button>
      <div className="min-w-0 max-w-[40vw] text-right leading-tight md:max-w-none">
        <div className="truncate text-sm font-medium">{me.display_name || me.username}</div>
        <div className="hidden text-xs text-slate-500 sm:block dark:text-slate-400">
          {me.permissions.map((p) => permText[p]).join(" · ")}
          {me.method === "sso" ? " · Windows oturumu" : ""}
        </div>
      </div>
      <button className="btn-ghost p-2" title="Çıkış" aria-label="Çıkış" onClick={logout}>
        <Icon name="logout" />
      </button>
    </header>
  );
}
