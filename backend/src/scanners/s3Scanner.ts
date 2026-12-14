import type { CollectedS3Data } from '../collectors/s3Collector';
import type { EvaluatedFinding } from '../models/Finding';

export function evaluateS3Checks(data: CollectedS3Data): EvaluatedFinding[] {
  const findings: EvaluatedFinding[] = [];

  // S3-01: Account-level Block Public Access
  findings.push({
    ruleId: 'S3-01',
    resourceArn: `arn:aws:s3:::${data.accountId}:account-public-access-block`,
    region: 'global',
    status: data.accountBlockPublicAccessEnabled ? 'PASS' : 'FAIL',
    rawConfig: {
      scope: 'account',
      accountBlockPublicAccessEnabled: data.accountBlockPublicAccessEnabled,
    },
  });

  // S3-01 & S3-02 per bucket
  for (const bucket of data.buckets) {
    findings.push({
      ruleId: 'S3-01',
      resourceArn: bucket.arn,
      region: bucket.region,
      status: bucket.blockPublicAccessEnabled ? 'PASS' : 'FAIL',
      rawConfig: {
        scope: 'bucket',
        bucketName: bucket.name,
        blockPublicAccessEnabled: bucket.blockPublicAccessEnabled,
      },
    });

    findings.push({
      ruleId: 'S3-02',
      resourceArn: bucket.arn,
      region: bucket.region,
      status: bucket.defaultEncryptionEnabled ? 'PASS' : 'FAIL',
      rawConfig: {
        bucketName: bucket.name,
        defaultEncryptionEnabled: bucket.defaultEncryptionEnabled,
        encryptionAlgorithm: bucket.encryptionAlgorithm,
      },
    });
  }

  return findings;
}
