
import { type ReactNode } from 'react';

export function NavLink({ active, children, ...props }: { active?: boolean; children: ReactNode; [key: string]: any }) {
  return (
    <a className={`nav-link ${active ? 'active' : ''}`} {...props}>
      {children}
    </a>
  );
}

export interface MastheadProps {
  user: { username: string; role: string } | null;
  onSignOut: () => void;
  theme: 'light' | 'dark';
  toggleTheme: () => void;
}

export function Masthead({ user, onSignOut, theme, toggleTheme }: MastheadProps) {
  return (
    <header className="masthead">
      <div className="masthead-inner">
        <a href="/" className="brand" style={{ textDecoration: 'none' }}>
          <div className="brand-mark">&#10004;</div>
          <div className="brand-text">
            <span className="brand-name">Assay</span>
            <span className="brand-sub">release review laboratory</span>
          </div>
        </a>
        <nav className="nav">
          <NavLink href="/" active>1 <span className="nav-num">overview</span></NavLink>
          <NavLink href="/triages">2 <span className="nav-num">triage</span></NavLink>
          <NavLink href="/release">3 <span className="nav-num">new review</span></NavLink>
          <NavLink href="/releases">4 <span className="nav-num">releases</span></NavLink>
          <NavLink href="/policies">5 <span className="nav-num">policy</span></NavLink>
          <NavLink href="/attestations">6 <span className="nav-num">attestations</span></NavLink>
          <NavLink href="/validation">7 <span className="nav-num">validation</span></NavLink>
          <NavLink href="/tokens">8 <span className="nav-num">tokens</span></NavLink>
        </nav>
        <div className="masthead-side">
          <div className="user-chip">
            <div className="user-avatar">{user?.username.charAt(0)?.toUpperCase() ?? '?'}</div>
            {user && (
              <>
                <span className="user-name">{user.username}</span>
                <span className="role-tag">{user.role}</span>
              </>
            )}
          </div>
          <button className="icon-btn" onClick={toggleTheme} title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'} aria-label={theme === 'dark' ? 'Light mode' : 'Dark mode'}>
            {theme === 'dark' ? (
              <svg width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 1 21 12.79" />
              </svg>
            ) : (
              <svg width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 1 21 12.79" />
                <circle cx="12" cy="12" r="3" />
              </svg>
            )}
          </button>
          <button className="icon-btn" onClick={onSignOut} title="Sign out" aria-label="Sign out">
            <svg width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
              <polyline points="16 17 21 12 16 7" />
              <line x1="21" y1="21" x2="16" y2="21" />
            </svg>
          </button>
        </div>
      </div>
    </header>
  );
}

export function Footer() {
  return (
    <footer className="footer">
      <span>Assay v1.0.0 &mdash; free and open source (Apache-2.0). No paid tier, no seat limits, no payments.</span>
      <span>Self-hosted. Bind to loopback unless ASSAY_PUBLIC_URL is set.</span>
      <span><a href="/docs/security.html" target="_blank" rel="noopener noreferrer">security</a> &bull; <a href="/docs/deploy.html" target="_blank" rel="noopener noreferrer">deploy</a></span>
      <span>MIT-licensed sample shims in <code style={{ color: 'inherit' }}>server/src/analyzer/shims</code>.</span>
    </footer>
  );
}
