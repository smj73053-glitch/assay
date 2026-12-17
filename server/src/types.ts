export type Ecosystem = 'npm' | 'pypi';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Verdict = 'allow' | 'review' | 'block';
export type Role = 'admin' | 'reviewer';

export interface HookSpec {
  event: string;
  command: string;
  source: 'package.json' | 'binding.gyp' | 'implicit-node-gyp' | 'pypi-pth' | 'pypi-build' | 'pypi-import';
}

export interface StaticFinding {
  id: string;
  rule: string;
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  file?: string;
  line?: number;
  evidence?: string;
}

export interface StaticReport {
  ecosystem: Ecosystem;
  profile: 'npm-install-hook' | 'npm-native-build' | 'none' | 'pypi-site';
  hooks: HookSpec[];
  hasInstallHook: boolean;
  files: { path: string; size: number; sha256: string }[];
  fileCount: number;
  totalBytes: number;
  fingerprint: string;
  findings: StaticFinding[];
  skipped: string[];
  pthFiles: { file: string; lines: { line: number; text: string; executable: boolean }[] }[];
}

export interface SandboxEvent {
  src: string;
  t: string;
  ts?: number;
  [key: string]: unknown;
}

export interface Capability {
  key: string;
  label: string;
  category: 'credentials' | 'network' | 'execution' | 'filesystem' | 'persistence' | 'propagation' | 'evasion';
  severity: Severity;
  count: number;
  evidence: string[];
}

export interface NormalizedBehavior {
  capabilities: Capability[];
  indicators: {
    canaryExfil: boolean;
    canaryLabels: string[];
    secretReads: string[];
    secretEnvReads: string[];
    domains: string[];
    ips: string[];
    httpRequests: { method: string; host: string; path: string; canaries: string[] }[];
    spawns: { cmd: string; args: string[] }[];
    suspiciousSpawns: string[];
    metadataAccess: boolean;
    persistenceWrites: string[];
    propagation: boolean;
    obfuscation: boolean;
    downloads: string[];
    tlsSni: string[];
    alternateRuntime: string[];
  };
  counts: { events: number; bySource: Record<string, number>; byType: Record<string, number> };
  integrity: {
    eventLogPresent: boolean;
    observerReady: boolean;
    nodeShimLoaded: boolean;
    pythonShimLoaded: boolean;
    parseErrors: number;
  };
  homeChanges: { path: string; change: 'created' | 'modified' | 'deleted'; size?: number; sha256?: string; canaryFile: string | null }[];
  packageWrites: string[];
}

export interface Finding {
  id: string;
  rule: string;
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  evidence: string[];
  tactic?: string;
}

export interface BehaviorDiff {
  comparable: boolean;
  baseReviewId?: string;
  baseVersion?: string;
  newCapabilities: string[];
  removedCapabilities: string[];
  newDomains: string[];
  newIps: string[];
  newSecretReads: string[];
  newSpawns: string[];
  newCanaryLabels: string[];
  severityDelta: number;
  riskDelta: number;
  summary: string[];
}

export interface Policy {
  version: 1;
  name: string;
  description: string;
  rules: {
    blockOnCanaryExfil: boolean;
    blockOnSecretReadWithNetwork: boolean;
    blockOnPropagation: boolean;
    blockOnMetadataAccess: boolean;
    blockOnPersistence: boolean;
    reviewOnNewDomain: boolean;
    reviewOnSecretRead: boolean;
    reviewOnObfuscation: boolean;
    reviewOnAlternateRuntime: boolean;
    allowDomains: string[];
    maxRiskAllow: number;
    maxRiskReview: number;
  };
}

export interface PolicyEval {
  verdict: Verdict;
  policyVerdict: Verdict;
  reasons: string[];
  matchedRules: string[];
  policyName: string;
}

export interface RiskReport {
  score: number;
  verdict: Verdict;
  findings: Finding[];
  summary: string;
}

export interface ReviewRow {
  id: string;
  created_by: string | null;
  source: 'registry' | 'fixture' | 'validation';
  ecosystem: Ecosystem;
  package_name: string;
  version: string;
  compare_version: string | null;
  compare_review_id: string | null;
  status: 'queued' | 'running' | 'completed' | 'failed';
  stage: string;
  progress: number;
  error: string | null;
  verdict: Verdict | null;
  policy_verdict: Verdict | null;
  risk_score: number | null;
  canary_hits: number;
  has_hook: number;
  fixture_id: string | null;
  duration_ms: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface StaticAnalysisInput {
  dir: string;
  ecosystem: Ecosystem;
  packageJson?: Record<string, unknown>;
}
