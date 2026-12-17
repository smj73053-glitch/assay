import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

interface AuthValue {
  token: string | null;
  csrfToken: string | null;
  setCsrfToken: (t: string | null) => void;
  ready: boolean;
}
const AuthCtx = createContext<AuthValue>({ token: null, csrfToken: null, setCsrfToken: () => {}, ready: false });

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/auth/status', { credentials: 'same-origin', cache: 'no-store' })
      .then((r) => r.json())
      .then((data: any) => {
        if (cancelled) return;
        if (data.csrfToken) setCsrfToken(data.csrfToken);
        setReady(true);
      })
      .catch(() => setReady(true));
    return () => { cancelled = true; };
  }, []);

  const value = { token, setToken, csrfToken, setCsrfToken, ready };
  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

export function useAuth() {
  return useContext(AuthCtx);
}

export function withAuth(Component: React.ComponentType<any>) {
  return function Wrapped(props: any) {
    const { token, ready } = useAuth();
    if (!ready) return null;
    if (!token) return <div className="empty"><div className="empty-title">Not signed in</div><p className="empty-text">Sign in to view this page.</p></div>;
    return <Component {...props} token={token} />;
  };
}

export function bearerHeader(token: string) {
  return { Authorization: `Bearer ${token}` };
}
