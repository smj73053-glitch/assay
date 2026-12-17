import type { Severity, Verdict } from '../types';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return '—';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '—';
  const diff = Date.now() - t;
  if (diff < 0) return 'just now';
  const s = Math.floor(diff / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d}d ago`;
  return new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function shortDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '—';
  return new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function fmtDuration(ms: number | null | undefined): string {
  if (ms == null) return '—';
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function fmtBytes(n: number | null | undefined): string {
  if (n == null) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function verdictTone(v: Verdict | null | undefined): 'ok' | 'warn' | 'bad' | 'neutral' {
  if (v === 'allow') return 'ok';
  if (v === 'review') return 'warn';
  if (v === 'block') return 'bad';
  return 'neutral';
}

export function severityClass(s: Severity | string): string {
  return ['critical', 'high', 'medium', 'low', 'info'].includes(s) ? s : 'info';
}

export function verdictLabel(v: Verdict | null | undefined): string {
  if (!v) return 'PENDING';
  return v.toUpperCase();
}

export function relTime(ts: number | undefined, base: number | undefined): string {
  if (ts == null || base == null) return '';
  const d = Math.max(0, ts - base);
  if (d < 1000) return `+${d}ms`;
  return `+${(d / 1000).toFixed(2)}s`;
}

export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function humanStage(stage: string): string {
  const map: Record<string, string> = {
    queued: 'Queued for review',
    fetch: 'Fetch release artifact',
    verify: 'Verify integrity hash',
    extract: 'Safe archive extraction',
    static: 'Static analysis of hooks',
    sandbox: 'Sealed sandbox detonation',
    normalize: 'Normalize behavior into capabilities',
    diff: 'Differential review vs baseline',
    policy: 'Policy evaluation & risk score',
    attest: 'Sign attestation',
    completed: 'Review complete',
    failed: 'Review failed',
  };
  return map[stage] || stage.replace(/_/g, ' ');
}

export const STAGES = ['fetch', 'verify', 'extract', 'static', 'sandbox', 'normalize', 'diff', 'policy', 'attest'];
