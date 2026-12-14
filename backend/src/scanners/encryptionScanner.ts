import type { CollectedEc2RegionData } from '../collectors/ec2Collector';
import type { CollectedRdsInstance } from '../collectors/rdsCollector';
import type { EvaluatedFinding } from '../models/Finding';

export function evaluateEncryptionAndRdsChecks(params: {
  accountId: string;
  ec2Regions: CollectedEc2RegionData[];
  rdsInstances: CollectedRdsInstance[];
}): EvaluatedFinding[] {
  const findings: EvaluatedFinding[] = [];

  // EC2-02: EBS default encryption enabled per active region
  for (const reg of params.ec2Regions) {
    findings.push({
      ruleId: 'EC2-02',
      resourceArn: `arn:aws:ec2:${reg.region}:${params.accountId}:ebs-default-encryption`,
      region: reg.region,
      status: reg.ebsEncryptionByDefault ? 'PASS' : 'FAIL',
      rawConfig: {
        region: reg.region,
        ebsEncryptionByDefault: reg.ebsEncryptionByDefault,
      },
    });
  }

  // RDS-01 & RDS-02
  for (const db of params.rdsInstances) {
    findings.push({
      ruleId: 'RDS-01',
      resourceArn: db.arn,
      region: db.region,
      status: db.publiclyAccessible ? 'FAIL' : 'PASS',
      rawConfig: {
        dbInstanceIdentifier: db.dbInstanceIdentifier,
        engine: db.engine,
        publiclyAccessible: db.publiclyAccessible,
      },
    });

    const rds02Pass = db.storageEncrypted && db.backupRetentionPeriod > 0;
    findings.push({
      ruleId: 'RDS-02',
      resourceArn: db.arn,
      region: db.region,
      status: rds02Pass ? 'PASS' : 'FAIL',
      rawConfig: {
        dbInstanceIdentifier: db.dbInstanceIdentifier,
        engine: db.engine,
        storageEncrypted: db.storageEncrypted,
        backupRetentionPeriod: db.backupRetentionPeriod,
      },
    });
  }

  return findings;
}
