export type Verdict = 'allow' | 'review' | 'block';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface User {
  id: string;
  username: string;
  role: 'admin' | 'reviewer';
  created_at?: string;
}

export interface AuthStatus {
  setupRequired: boolean;
  authenticated: boolean;
  user: User | null;
  csrfToken: string | null;
  version: string;
  sandbox: {
    bwrap: boolean;
    bwrapVersion: string | null;
    cObserver: boolean;
    python: boolean;
    node: string;
    unprivilegedUserns: boolean | null;
  };
}

export interface ReviewDecision {
  id?: string;
  action: 'allow' | 'block';
  actor: string;
  reason: string;
  created_at?: string;
  decidedAt?: string;
}

export interface ReviewRow {
  id: string;
  created_by: string | null;
  source: 'registry' | 'fixture' | 'validation';
  ecosystem: 'npm' | 'pypi';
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
  decision?: { action: 'allow' | 'block'; actor: string | null; reason: string; created_at: string } | null;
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
  ecosystem: string;
  profile: string;
  hooks: { event: string; command: string; source: string }[];
  hasInstallHook: boolean;
  files: { path: string; size: number; sha256: string }[];
  fileCount: number;
  totalBytes: number;
  fingerprint: string;
  findings: StaticFinding[];
  skipped: string[];
  pthFiles: { file: string; lines: { line: number; text: string; executable: boolean }[] }[];
}

export interface Capability {
  key: string;
  label: string;
  category: string;
  severity: Severity;
  count: number;
  evidence: string[];
}

export interface Behavior {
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
  homeChanges: { path: string; change: string; size?: number; sha256?: string; canaryFile: string | null }[];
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

export interface RiskReport {
  score: number;
  verdict: Verdict;
  findings: Finding[];
  summary: string;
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

export interface SandboxMeta {
  ran?: boolean;
  engine?: string;
  hookCommand?: string | null;
  error?: string | null;
  isolation?: string[];
  integrity?: {
    eventLogPresent?: boolean;
    observerReady?: boolean;
    nodeShimLoaded?: boolean;
    pythonShimLoaded?: boolean;
  };
  homeChanges?: { path: string; change: string; canaryFile: string | null }[];
  durationMs?: number;
  exitCode?: number | null;
  timedOut?: boolean;
  [key: string]: unknown;
}

export interface RawMeta {
  events?: { src: string; t: string; ts?: number; [key: string]: unknown }[];
  stdout?: string;
  stderr?: string;
  exitCode?: number | null;
  parseErrors?: number;
  [key: string]: unknown;
}

export interface Attestation {
  id: string;
  reviewId: string;
  kind: string;
  issuer: string;
  createdAt: string;
  payload: Record<string, unknown> | null;
  signature: string;
  verified: boolean;
  publicKeyPem?: string;
  signatureAlgorithm?: string;
  canonicalization?: string;
}

export interface ReviewDetail {
  review: ReviewRow;
  static: StaticReport | null;
  behavior: Behavior | null;
  diff: BehaviorDiff | null;
  risk: RiskReport | null;
  policy: PolicyEval | null;
  sandbox: SandboxMeta | null;
  raw: RawMeta | null;
  tarball: Record<string, unknown> | null;
  decisions: { id: string; review_id: string; actor: string; action: 'allow' | 'block'; reason: string; created_at: string }[];
  attestations: Attestation[];
  baseline: { id: string; package_name: string; version: string; verdict: Verdict | null; status: string } | null;
  effectiveVerdict: Verdict | null;
}

export interface Fixture {
  id: string;
  package: string;
  version: string;
  ecosystem: 'npm' | 'pypi';
  label: 'benign' | 'malicious';
  expected: Verdict;
  category: string;
  description: string;
  techniques: string[];
  compareId: string | null;
}

export interface Overview {
  stats: {
    total: number;
    completed: number;
    allow: number;
    review: number;
    block: number;
    failed: number;
    avgRisk: number | null;
    avgDurationMs: number | null;
    canaryHits: number;
    hooks: number;
    sandboxed: number;
  };
  trend: { day: string; allow: number; review: number; block: number }[];
  recent: ReviewRow[];
  queue: { active: number; waiting: number; maxConcurrent: number; completed: number };
  capabilityDistribution: { key: string; label: string; category: string; severity: string; reviews: number }[];
  policy: { name: string; updatedAt: string; updatedBy: string } & Record<string, unknown>;
  validation: {
    id?: string;
    at: string;
    total?: number;
    passed?: number;
    maliciousDetected?: number;
    maliciousTotal?: number;
    benignAllowed?: number;
    benignTotal?: number;
    falsePositives?: number;
    falseNegatives?: number;
  } | null;
}

export interface ValidationResult {
  runId: string;
  startedAt: string;
  finishedAt: string;
  total: number;
  passed: number;
  failed: number;
  maliciousTotal: number;
  maliciousDetected: number;
  benignTotal: number;
  benignAllowed: number;
  falsePositives: number;
  falseNegatives: number;
  avgDurationMs: number;
  cases: {
    fixtureId: string;
    package: string;
    version: string;
    ecosystem: string;
    label: string;
    expected: Verdict;
    actual: Verdict | null;
    passed: boolean;
    riskScore: number | null;
    canaryHits: number;
    durationMs: number | null;
    triggeredRules: string[];
    newDomains: string[];
    reviewId?: string;
    error?: string | null;
  }[];
}
