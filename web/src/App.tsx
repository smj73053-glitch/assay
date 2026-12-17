import { useEffect, useState } from 'react';
import { useTheme } from './lib/theme';
import { applyTheme } from './lib/theme';
import { Masthead, Footer } from './components/layout';
import { SetupForm } from './components/auth-form';
import { RouterProvider } from './lib/router';
import type { User } from './types';
import { Home } from './pages/home';
import { SignInPage } from './pages/sign-in';
import { TriagePage } from './pages/triage';
import { NewReviewPage } from './pages/new-review';
import { ReleasePage } from './pages/release';
import { ReleasesPage } from './pages/releases';
import { PoliciesPage } from './pages/policies';
import { AttestationsPage } from './pages/attestations';
import { ValidationPage } from './pages/validation';
import { AdminPage } from './pages/admin';

const PUBLIC_PATHS = ['/', '/sign-in', '/setup'];

function App() {
  const { theme, toggle } = useTheme();
  const [auth, setAuth] = useState<{ setupRequired: boolean; user: User | null } | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    fetch('/api/auth/status', { credentials: 'same-origin', cache: 'no-store' })
      .then((r) => r.json())
      .then((data: any) => setAuth({ setupRequired: Boolean(data.setupRequired), user: data.user || null }))
      .catch(() => setAuth({ setupRequired: false, user: null }))
      .finally(() => setLoading(false));
  }, []);

  const user = auth?.user || null;
  const needsSetup = auth?.setupRequired ?? false;
  const authed = Boolean(user);

  if (loading) return null;

  // Sign-in wall: public routes always allowed; anything else requires auth.
  const pathname = window.location.pathname + window.location.search;
  if (!PUBLIC_PATHS.includes(pathname) && !authed) {
    return <SignInPage />;
  }

  return (
    <RouterProvider>
      <div className="app-shell">
        {!needsSetup && <Masthead user={user} onSignOut={signOut} theme={theme} toggleTheme={toggle} />}
        {needsSetup ? (
          <main className="page page-narrow">
            <SetupForm />
          </main>
        ) : (
          <main className="page">
            <Routes />
          </main>
        )}
        <Footer />
      </div>
    </RouterProvider>
  );
}

export default App;

function signOut() {
  fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' }).finally(() => {
    window.location.pathname = '/sign-in';
  });
}

function Routes() {
  const pathname = window.location.pathname + window.location.search;
  if (pathname === '/sign-in') return <SignInPage />;
  if (pathname.startsWith('/release')) return <NewReviewPage />;
  if (pathname.startsWith('/reviews/')) return <ReleasePage id={pathname.split('/reviews/')[1].split('?')[0]} />;
  if (pathname === '/releases') return <ReleasesPage />;
  if (pathname === '/policies') return <PoliciesPage />;
  if (pathname === '/attestations') return <AttestationsPage />;
  if (pathname === '/validation') return <ValidationPage />;
  if (pathname === '/tokens') return <AdminPage />;
  if (pathname === '/triages') return <TriagePage />;
  return <Home />;
}
