import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clipboard,
  ClipboardCheck,
  Copy,
  FileSearch,
  Inbox,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import type { Severity, Verdict } from '../types';
import { cx, severityClass, verdictLabel, verdictTone } from '../lib/format';

export function Stamp({ verdict, size = 'md', sub }: { verdict: Verdict | null | undefined; size?: 'sm' | 'md' | 'lg'; sub?: string }) {
  const v = verdict || 'review';
  return (
    <span className={cx('stamp', `stamp-${v}`, size === 'lg' && 'stamp-lg', size === 'md' && 'stamp-md', size === 'sm' && 'stamp-sm')} aria-label={`Verdict: ${verdictLabel(verdict)}`}>
      {verdictLabel(verdict)}
      {sub && size === 'lg' && <span className="stamp-sub">{sub}</span>}
    </span>
  );
}

export function Tag({ children, tone = 'neutral', title }: { children: ReactNode; tone?: 'neutral' | 'accent' | 'ok' | 'warn' | 'bad' | 'info'; title?: string }) {
  return (
    <span className={`tag tag-${tone}`} title={title}>
      {children}
    </span>
  );
}

export function VerdictTag({ verdict }: { verdict: Verdict | null | undefined }) {
  const tone = verdictTone(verdict);
  return <Tag tone={tone === 'ok' ? 'ok' : tone === 'bad' ? 'bad' : tone === 'warn' ? 'warn' : 'neutral'}>{verdictLabel(verdict)}</Tag>;
}

export function Severity({ value, label = true }: { value: Severity | string; label?: boolean }) {
  const c = severityClass(value);
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }} title={`Severity: ${c}`}>
      <span className={`sev sev-${c}`} />
      {label && <span className={`sev-label ${c}`}>{c}</span>}
    </span>
  );
}

export function SectionHead({ num, title, note, action }: { num: string; title: string; note?: ReactNode; action?: ReactNode }) {
  return (
    <div className="section-head">
      <div className="section-title">
        <span className="section-num">{num}</span>
        <h2 className="section-name">{title}</h2>
        {note && <span className="section-note">{note}</span>}
      </div>
      {action}
    </div>
  );
}

export function PageHead({ kicker, title, lede, actions }: { kicker: string; title: ReactNode; lede?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <div className="kicker">{kicker}</div>
        <h1 className="page-title">{title}</h1>
        {lede && <p className="page-lede">{lede}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '28px 4px', color: 'var(--muted)', fontFamily: 'var(--font-mono)', fontSize: 12 }}>
      <span className="spinner" /> {label}
    </div>
  );
}

export function Skeleton({ h = 16, w = '100%', style }: { h?: number; w?: string | number; style?: React.CSSProperties }) {
  return <div className="skeleton" style={{ height: h, width: w, ...style }} />;
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="banner bad" role="alert">
      <XCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
      <div style={{ flex: 1 }}>
        <strong>Something went wrong.</strong> {message}
      </div>
      {onRetry && (
        <button className="btn btn-secondary btn-sm" onClick={onRetry}>
          <RefreshCw size={12} /> Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ icon, title, text, action }: { icon?: ReactNode; title: string; text?: string; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-icon">{icon || <Inbox size={20} />}</div>
      <div className="empty-title">{title}</div>
      {text && <p className="empty-text">{text}</p>}
      {action}
    </div>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  const timer = useRef<number | null>(null);
  useEffect(() => () => { if (timer.current) window.clearTimeout(timer.current); }, []);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } catch { /* noop */ }
      ta.remove();
    }
    setDone(true);
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setDone(false), 1600);
  }
  return (
    <button type="button" className="copy-btn" onClick={copy} aria-label={label}>
      {done ? <ClipboardCheck size={11} /> : <Copy size={11} />} {done ? 'Copied' : label}
    </button>
  );
}

export function Freshness({ at }: { at?: string | null }) {
  if (!at) return null;
  return (
    <span className="tiny muted mono" title={at}>
      {new Date(at).toLocaleString()}
    </span>
  );
}

export function Toast({ kind, message, onClose }: { kind: 'ok' | 'bad' | 'warn'; message: string; onClose?: () => void }) {
  return (
    <div className={`banner ${kind === 'ok' ? 'ok' : kind === 'bad' ? 'bad' : 'warn'}`} role="status" style={{ alignItems: 'center' }}>
      {kind === 'ok' ? <CheckCircle2 size={15} /> : kind === 'bad' ? <XCircle size={15} /> : <AlertTriangle size={15} />}
      <span style={{ flex: 1 }}>{message}</span>
      {onClose && (
        <button className="btn btn-ghost btn-sm" onClick={onClose} aria-label="Dismiss">
          Dismiss
        </button>
      )}
    </div>
  );
}

export const icons = { Check, Clipboard, FileSearch, ShieldAlert, Inbox, AlertTriangle };
