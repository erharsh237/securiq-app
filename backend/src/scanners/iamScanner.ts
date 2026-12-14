import type { CollectedIamData } from '../collectors/iamCollector';
import type { EvaluatedFinding } from '../models/Finding';

const NINETY_DAYS_MS = 90 * 24 * 60 * 60 * 1000;

export function evaluateIamChecks(
  data: CollectedIamData,
  now: Date = new Date()
): EvaluatedFinding[] {
  const findings: EvaluatedFinding[] = [];

  // IAM-01: Root account MFA enabled & zero active root access keys
  const iam01Pass = data.rootMfaEnabled && data.rootAccessKeysPresent === 0;
  findings.push({
    ruleId: 'IAM-01',
    resourceArn: `arn:aws:iam::${data.accountId}:root`,
    region: 'global',
    status: iam01Pass ? 'PASS' : 'FAIL',
    rawConfig: {
      rootMfaEnabled: data.rootMfaEnabled,
      rootAccessKeysPresent: data.rootAccessKeysPresent,
    },
  });

  // IAM-02: No IAM users with AdministratorAccess without MFA
  const adminUsers = data.users.filter((u) => u.hasAdminAccess);
  if (adminUsers.length === 0) {
    findings.push({
      ruleId: 'IAM-02',
      resourceArn: `arn:aws:iam::${data.accountId}:policy/AdministratorAccess`,
      region: 'global',
      status: 'PASS',
      rawConfig: { adminUsersChecked: 0 },
    });
  } else {
    for (const user of adminUsers) {
      findings.push({
        ruleId: 'IAM-02',
        resourceArn: user.arn,
        region: 'global',
        status: user.hasMfa ? 'PASS' : 'FAIL',
        rawConfig: {
          userName: user.userName,
          hasAdminAccess: true,
          hasMfa: user.hasMfa,
        },
      });
    }
  }

  // IAM-03: No unused IAM access keys older than 90 days
  const activeKeys = data.users.flatMap((u) =>
    u.accessKeys
      .filter((k) => k.status === 'Active')
      .map((k) => ({ user: u, key: k }))
  );

  if (activeKeys.length === 0) {
    findings.push({
      ruleId: 'IAM-03',
      resourceArn: `arn:aws:iam::${data.accountId}:access-keys`,
      region: 'global',
      status: 'PASS',
      rawConfig: { activeAccessKeysChecked: 0 },
    });
  } else {
    for (const { user, key } of activeKeys) {
      const referenceIso = key.lastUsedDate || key.createDate;
      const ageMs = referenceIso ? now.getTime() - new Date(referenceIso).getTime() : 0;
      const isStale = ageMs > NINETY_DAYS_MS;

      findings.push({
        ruleId: 'IAM-03',
        resourceArn: `${user.arn}/access-key/${key.accessKeyId}`,
        region: 'global',
        status: isStale ? 'FAIL' : 'PASS',
        rawConfig: {
          userName: user.userName,
          accessKeyId: key.accessKeyId,
          lastUsedDate: key.lastUsedDate ?? null,
          createDate: key.createDate ?? null,
          ageDays: Math.floor(ageMs / (24 * 60 * 60 * 1000)),
        },
      });
    }
  }

  return findings;
}
