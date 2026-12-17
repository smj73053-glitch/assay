import { BehaviorDiff, NormalizedBehavior, RiskReport, StaticReport } from '../types.js';
import { ReviewRow } from '../types.js';

export interface DiffInput {
  current: NormalizedBehavior | null;
  currentRisk: RiskReport;
  currentStatic: StaticReport;
  base: {
    review: ReviewRow;
    behavior: NormalizedBehavior | null;
    risk: RiskReport | null;
    staticReport: StaticReport | null;
  } | null;
}

const SEV_SCORE: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

/** Compares the behavior and static surface of a release against a baseline review. */
export function buildDiff(input: DiffInput): BehaviorDiff {
  const { current, currentRisk, currentStatic, base } = input;
  if (!base) {
    return {
      comparable: false,
      newCapabilities: [],
      removedCapabilities: [],
      newDomains: [],
      newIps: [],
      newSecretReads: [],
      newSpawns: [],
      newCanaryLabels: [],
      severityDelta: 0,
      riskDelta: 0,
      summary: ['No prior reviewed release to compare against. This is a baseline review.'],
    };
  }
  const baseBehavior = base.behavior;
  const baseRisk = base.risk;
  const baseStatic = base.staticReport;

  if (!current || !baseBehavior) {
    return {
      comparable: false,
      baseReviewId: base.review.id,
      baseVersion: base.review.version,
      newCapabilities: [],
      removedCapabilities: [],
      newDomains: [],
      newIps: [],
      newSecretReads: [],
      newSpawns: [],
      newCanaryLabels: [],
      severityDelta: currentRisk.score - (baseRisk?.score ?? 0),
      riskDelta: currentRisk.score - (baseRisk?.score ?? 0),
      summary: ['One of the two releases had no install hook, so behavioral comparison is limited. Review static changes manually.'],
    };
  }

  const curCaps = new Set(current.capabilities.map((c) => c.key));
  const baseCaps = new Set(baseBehavior.capabilities.map((c) => c.key));
  const newCapabilities = [...curCaps].filter((k) => !baseCaps.has(k));
  const removedCapabilities = [...baseCaps].filter((k) => !curCaps.has(k));

  const baseDomains = new Set(baseBehavior.indicators.domains);
  const baseIps = new Set(baseBehavior.indicators.ips);
  const baseSecrets = new Set(baseBehavior.indicators.secretReads);
  const baseEnv = new Set(baseBehavior.indicators.secretEnvReads);
  const baseCanaries = new Set(baseBehavior.indicators.canaryLabels);
  const baseSpawnKeys = new Set(baseBehavior.indicators.spawns.map((s) => `${s.cmd} ${s.args.join(' ')}`));

  const newDomains = current.indicators.domains.filter((d) => !baseDomains.has(d));
  const newIps = current.indicators.ips.filter((d) => !baseIps.has(d));
  const newSecretReads = [...current.indicators.secretReads.filter((s) => !baseSecrets.has(s)), ...current.indicators.secretEnvReads.filter((s) => !baseEnv.has(s))];
  const newSpawns = current.indicators.spawns.map((s) => `${s.cmd} ${s.args.join(' ')}`).filter((s) => !baseSpawnKeys.has(s)).slice(0, 12);
  const newCanaryLabels = current.indicators.canaryLabels.filter((c) => !baseCanaries.has(c));

  const baseSeverity = (baseRisk?.findings || []).reduce((a, f) => a + (SEV_SCORE[f.severity] || 0), 0);
  const curSeverity = currentRisk.findings.reduce((a, f) => a + (SEV_SCORE[f.severity] || 0), 0);
  const severityDelta = curSeverity - baseSeverity;
  const riskDelta = currentRisk.score - (baseRisk?.score ?? 0);

  const summary: string[] = [];
  if (newCapabilities.length) summary.push(`Adds ${newCapabilities.length} capability(ies): ${newCapabilities.join(', ')}.`);
  if (removedCapabilities.length) summary.push(`Drops ${removedCapabilities.length} capability(ies): ${removedCapabilities.join(', ')}.`);
  if (newDomains.length) summary.push(`Contacts ${newDomains.length} new domain(s): ${newDomains.slice(0, 5).join(', ')}.`);
  if (newIps.length) summary.push(`Contacts ${newIps.length} new IP(s): ${newIps.slice(0, 5).join(', ')}.`);
  if (newSecretReads.length) summary.push(`Newly reads ${newSecretReads.slice(0, 5).join(', ')}.`);
  if (newSpawns.length) summary.push(`New processes: ${newSpawns.slice(0, 4).join(' | ')}.`);
  if (baseStatic && currentStatic.fingerprint !== baseStatic.fingerprint) {
    const baseRules = new Set(baseStatic.findings.map((f) => f.rule));
    const addedRules = [...new Set(currentStatic.findings.map((f) => f.rule))].filter((r) => !baseRules.has(r));
    if (addedRules.length) summary.push(`New static finding rules: ${addedRules.join(', ')}.`);
  }
  if (!summary.length) summary.push('No new capabilities, destinations, secret reads, or static findings versus the baseline.');
  if (riskDelta !== 0) summary.push(`Risk score ${riskDelta > 0 ? 'increases' : 'decreases'} by ${Math.abs(riskDelta)} points (${baseRisk?.score ?? 0} → ${currentRisk.score}).`);

  return {
    comparable: true,
    baseReviewId: base.review.id,
    baseVersion: base.review.version,
    newCapabilities,
    removedCapabilities,
    newDomains,
    newIps,
    newSecretReads,
    newSpawns,
    newCanaryLabels,
    severityDelta,
    riskDelta,
    summary,
  };
}
