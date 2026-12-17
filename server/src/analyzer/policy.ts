import { z } from 'zod';
import { BehaviorDiff, NormalizedBehavior, Policy, PolicyEval, RiskReport, Verdict } from '../types.js';

export const policySchema = z.object({
  version: z.literal(1),
  name: z.string().min(1).max(80),
  description: z.string().max(500),
  rules: z.object({
    blockOnCanaryExfil: z.boolean(),
    blockOnSecretReadWithNetwork: z.boolean(),
    blockOnPropagation: z.boolean(),
    blockOnMetadataAccess: z.boolean(),
    blockOnPersistence: z.boolean(),
    reviewOnNewDomain: z.boolean(),
    reviewOnSecretRead: z.boolean(),
    reviewOnObfuscation: z.boolean(),
    reviewOnAlternateRuntime: z.boolean(),
    allowDomains: z.array(z.string().min(1).max(253)).max(200),
    maxRiskAllow: z.number().int().min(0).max(100),
    maxRiskReview: z.number().int().min(0).max(100),
  }),
});

export function validatePolicy(input: unknown): { ok: true; policy: Policy } | { ok: false; errors: string[] } {
  const parsed = policySchema.safeParse(input);
  if (!parsed.success) return { ok: false, errors: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`) };
  if (parsed.data.rules.maxRiskReview < parsed.data.rules.maxRiskAllow) {
    return { ok: false, errors: ['rules.maxRiskReview must be greater than or equal to rules.maxRiskAllow'] };
  }
  return { ok: true, policy: parsed.data as Policy };
}

/** Domain allowlist supports exact matches and `*.example.com` wildcard subdomains only. */
export function domainAllowed(host: string, allowDomains: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  for (const raw of allowDomains) {
    const rule = raw.toLowerCase().replace(/\.$/, '');
    if (rule.startsWith('*.')) {
      const suffix = rule.slice(1); // ".example.com"
      if (h.endsWith(suffix) && h.length > suffix.length) return true;
    } else if (h === rule) {
      return true;
    }
  }
  return false;
}

const RANK: Record<Verdict, number> = { allow: 0, review: 1, block: 2 };
function escalate(a: Verdict, b: Verdict): Verdict {
  return RANK[a] >= RANK[b] ? a : b;
}

export function evaluatePolicy(policy: Policy, risk: RiskReport, behavior: NormalizedBehavior | null, diff: BehaviorDiff | null, staticFindings: { rule: string; severity: string }[]): PolicyEval {
  const r = policy.rules;
  let verdict: Verdict = 'allow';
  const reasons: string[] = [];
  const matched: string[] = [];

  // Thresholds derived from the risk score.
  if (risk.score > r.maxRiskReview) verdict = 'block';
  else if (risk.score > r.maxRiskAllow) verdict = 'review';

  if (behavior) {
    const ind = behavior.indicators;
    const secretRead = ind.secretReads.length > 0 || ind.secretEnvReads.length > 0;
    const externalHosts = [...ind.domains, ...ind.ips].filter((h) => !domainAllowed(h, r.allowDomains));
    if (r.blockOnCanaryExfil && ind.canaryExfil) {
      verdict = escalate(verdict, 'block');
      matched.push('blockOnCanaryExfil');
      reasons.push(`Blocked by rule blockOnCanaryExfil: canary credential (${ind.canaryLabels.join(', ')}) was observed leaving the sandbox.`);
    }
    if (r.blockOnSecretReadWithNetwork && secretRead && (externalHosts.length > 0 || ind.httpRequests.length > 0 || ind.tlsSni.length > 0)) {
      verdict = escalate(verdict, 'block');
      matched.push('blockOnSecretReadWithNetwork');
      reasons.push('Blocked by rule blockOnSecretReadWithNetwork: credential reads combined with outbound network activity.');
    }
    if (r.blockOnPropagation && ind.propagation) {
      verdict = escalate(verdict, 'block');
      matched.push('blockOnPropagation');
      reasons.push('Blocked by rule blockOnPropagation: publish or repository-creation behavior indicates worm self-propagation.');
    }
    if (r.blockOnMetadataAccess && ind.metadataAccess) {
      verdict = escalate(verdict, 'block');
      matched.push('blockOnMetadataAccess');
      reasons.push('Blocked by rule blockOnMetadataAccess: attempted cloud instance metadata access.');
    }
    if (r.blockOnPersistence && ind.persistenceWrites.length) {
      verdict = escalate(verdict, 'block');
      matched.push('blockOnPersistence');
      reasons.push(`Blocked by rule blockOnPersistence: hook modified persistence files (${ind.persistenceWrites.slice(0, 3).join(', ')}).`);
    }
    if (r.reviewOnSecretRead && secretRead) {
      verdict = escalate(verdict, 'review');
      matched.push('reviewOnSecretRead');
      reasons.push('Review by rule reviewOnSecretRead: install hook reads credential files or secret environment variables.');
    }
    if (r.reviewOnObfuscation && ind.obfuscation) {
      verdict = escalate(verdict, 'review');
      matched.push('reviewOnObfuscation');
      reasons.push('Review by rule reviewOnObfuscation: obfuscated or invisible-Unicode content detected in the release.');
    }
    if (r.reviewOnAlternateRuntime && ind.alternateRuntime.length) {
      verdict = escalate(verdict, 'review');
      matched.push('reviewOnAlternateRuntime');
      reasons.push(`Review by rule reviewOnAlternateRuntime: hook invoked ${ind.alternateRuntime.join(', ')}.`);
    }
    if (r.reviewOnNewDomain && diff?.newDomains?.length) {
      const newNotAllowed = diff.newDomains.filter((h) => !domainAllowed(h, r.allowDomains));
      if (newNotAllowed.length) {
        verdict = escalate(verdict, 'review');
        matched.push('reviewOnNewDomain');
        reasons.push(`Review by rule reviewOnNewDomain: upgrade contacts new destination(s) ${newNotAllowed.slice(0, 4).join(', ')}.`);
      }
    }
    if (secretRead && r.blockOnSecretReadWithNetwork && externalHosts.length === 0 && ind.httpRequests.length === 0) {
      // Secret read without a network destination is still reviewed, not silently allowed.
      verdict = escalate(verdict, 'review');
      if (!matched.includes('reviewOnSecretRead')) matched.push('reviewOnSecretRead'), reasons.push('Review by rule reviewOnSecretRead: credential file or secret env access without network egress.');
    }
    const allowedNetwork = [...ind.domains, ...ind.ips].filter((h) => domainAllowed(h, r.allowDomains));
    if (allowedNetwork.length && verdict === 'allow') {
      reasons.push(`Network destinations within allowlist: ${allowedNetwork.slice(0, 4).join(', ')}.`);
    }
  }

  for (const f of staticFindings) {
    if ((f.rule === 'static.encoded-payload' || f.rule === 'static.pth-exec' || f.rule === 'static.hook-remote-exec') && RANK[verdict] < RANK.review) {
      verdict = 'review';
      matched.push(f.rule);
      reasons.push(`Review by policy: static high-severity finding ${f.rule}.`);
    }
  }

  if (!reasons.length) {
    reasons.push(verdict === 'allow' ? `Allowed: risk score ${risk.score} is within maxRiskAllow (${r.maxRiskAllow}).` : `Score ${risk.score} crosses policy threshold.`);
  }

  return { verdict, policyVerdict: verdict, reasons, matchedRules: [...new Set(matched)], policyName: policy.name };
}
