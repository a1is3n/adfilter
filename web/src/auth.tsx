import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError, request, setCsrfToken, setUnauthorizedHandler, type Me, type Perm } from "./api";

interface AuthState {
  me: Me | null;
  loading: boolean;
  // SSO denendi ve başarısız olduysa nedeni (forma düşülür).
  ssoError: string;
  login: (username: string, password: string) => Promise<void>;
  sso: () => Promise<boolean>;
  logout: () => Promise<void>;
  can: (p: Perm) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function useAuth() {
  const c = useContext(AuthContext);
  if (!c) throw new Error("AuthProvider yok");
  return c;
}

// Açılışta: var olan oturum → yoksa Kerberos SSO → o da olmazsa giriş formu.
export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMeState] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [ssoError, setSsoError] = useState("");

  const setMe = useCallback((m: Me | null) => {
    setCsrfToken(m?.csrf_token ?? "");
    setMeState(m);
  }, []);

  const sso = useCallback(async () => {
    try {
      const r = await request<Me>("GET", "/api/auth/sso");
      setMe(r.data);
      setSsoError("");
      return true;
    } catch (e) {
      // 401: tarayıcı bilet göndermedi (Intranet bölgesinde değil veya
      // Windows oturumu yok). 403: rol grubunda değil.
      if (e instanceof ApiError && e.status !== 401 && e.status !== 501) setSsoError(e.message);
      return false;
    }
  }, [setMe]);

  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null));
    (async () => {
      try {
        const r = await request<Me>("GET", "/api/auth/me");
        setMe(r.data);
      } catch {
        await sso();
      } finally {
        setLoading(false);
      }
    })();
  }, [setMe, sso]);

  const login = useCallback(
    async (username: string, password: string) => {
      const r = await request<Me>("POST", "/api/auth/login", { username, password });
      setMe(r.data);
    },
    [setMe],
  );

  const logout = useCallback(async () => {
    try {
      await request("POST", "/api/auth/logout", {});
    } finally {
      setMe(null);
    }
  }, [setMe]);

  const can = useCallback(
    (p: Perm) => {
      const ps = me?.permissions ?? [];
      return ps.includes(p) || (p === "view" && ps.includes("manage"));
    },
    [me],
  );

  return (
    <AuthContext.Provider value={{ me, loading, ssoError, login, sso, logout, can }}>{children}</AuthContext.Provider>
  );
}
