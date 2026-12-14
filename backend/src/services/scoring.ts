import { SEED_TOP_10_RULES, type EvaluatedFinding, type RuleId, type Severity } from '../models/Finding';

const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 15,
  HIGH: 8,
  MEDIUM: 4,
  LOW: 2,
};

export interface ScoreBreakdown {
  score: number;
  totalChecks: number;
  passedChecks: number;
  failedChecks: number;
  criticalFailures: number;
}

/**
 * Calculates a deterministic 0-100 Securiq Score weighted by rule severity.
 * This is a posture indicator, not a formal audit certification.
 */
export function calculateSecuriqScore(
  findings: Array<{ ruleId: RuleId; status: 'FAIL' | 'PASS' | 'SUPPRESSED' }>
): ScoreBreakdown {
  if (findings.length === 0) {
    return {
      score: 100,
      totalChecks: 0,
      passedChecks: 0,
      failedChecks: 0,
      criticalFailures: 0,
    };
  }

  let totalWeight = 0;
  let earnedWeight = 0;
  let passedChecks = 0;
  let failedChecks = 0;
  let criticalFailures = 0;

  for (const f of findings) {
    const meta = SEED_TOP_10_RULES[f.ruleId];
    const weight = meta ? SEVERITY_WEIGHT[meta.severity] : 4;
    totalWeight += weight;

    if (f.status === 'PASS' || f.status === 'SUPPRESSED') {
      earnedWeight += weight;
      passedChecks += 1;
    } else {
      failedChecks += 1;
      if (meta?.severity === 'CRITICAL') {
        criticalFailures += 1;
      }
    }
  }

  const rawScore = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 100;
  const score = Math.max(0, Math.min(100, rawScore));

  return {
    score,
    totalChecks: findings.length,
    passedChecks,
    failedChecks,
    criticalFailures,
  };
}

export function groupFindingsIntoBuckets<T extends { ruleId: RuleId; status: string }>(
  items: T[]
) {
  const criticalBlockers: T[] = [];
  const complianceGaps: T[] = [];
  const passingControls: T[] = [];

  for (const item of items) {
    if (item.status === 'PASS' || item.status === 'SUPPRESSED') {
      passingControls.push(item);
      continue;
    }
    const sev = SEED_TOP_10_RULES[item.ruleId]?.severity || 'MEDIUM';
    if (sev === 'CRITICAL') {
      criticalBlockers.push(item);
    } else {
      complianceGaps.push(item);
    }
  }

  return { criticalBlockers, complianceGaps, passingControls };
}

export function sortEvaluatedFindings(findings: EvaluatedFinding[]): EvaluatedFinding[] {
  const order: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  return [...findings].sort((a, b) => {
    const sa = order[SEED_TOP_10_RULES[a.ruleId]?.severity || 'LOW'];
    const sb = order[SEED_TOP_10_RULES[b.ruleId]?.severity || 'LOW'];
    return sa - sb;
  });
}
