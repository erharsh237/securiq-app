import type { RemediationSnippets } from './s3Fix';

const READ_ONLY_NOTICE =
  'Securiq is strictly read-only. Review and apply these snippets in your own Terraform or AWS CLI workflow, then click Verify Fix.';

export function generateEncryptionAndRdsRemediation(params: {
  ruleId: 'EC2-02' | 'RDS-01' | 'RDS-02';
  region: string;
  rawConfig: Record<string, unknown>;
}): RemediationSnippets {
  if (params.ruleId === 'EC2-02') {
    return {
      summary: `Enable EBS encryption by default in region ${params.region}.`,
      terraformHcl: `resource "aws_ebs_encryption_by_default" "enabled" {
  enabled = true
}`,
      awsCli: `aws ec2 enable-ebs-encryption-by-default --region ${params.region}`,
      readOnlyNotice: READ_ONLY_NOTICE,
    };
  }

  const dbId =
    (typeof params.rawConfig.dbInstanceIdentifier === 'string' &&
      params.rawConfig.dbInstanceIdentifier) ||
    'your-db-instance';

  if (params.ruleId === 'RDS-01') {
    return {
      summary: `Disable PubliclyAccessible on RDS instance "${dbId}" and place in private subnets.`,
      terraformHcl: `resource "aws_db_instance" "${dbId.replace(/[^a-zA-Z0-9_]/g, '_')}" {
  identifier          = "${dbId}"
  publicly_accessible = false
}`,
      awsCli: `aws rds modify-db-instance \\
  --region ${params.region} \\
  --db-instance-identifier ${dbId} \\
  --no-publicly-accessible \\
  --apply-immediately`,
      readOnlyNotice: READ_ONLY_NOTICE,
    };
  }

  return {
    summary: `Enable automated backups and KMS storage encryption for RDS instance "${dbId}".`,
    terraformHcl: `resource "aws_db_instance" "${dbId.replace(/[^a-zA-Z0-9_]/g, '_')}" {
  identifier              = "${dbId}"
  storage_encrypted       = true
  backup_retention_period = 7
}`,
    awsCli: `# Note: Existing unencrypted RDS instances must be restored from an encrypted snapshot copy:
aws rds modify-db-instance \\
  --region ${params.region} \\
  --db-instance-identifier ${dbId} \\
  --backup-retention-period 7 \\
  --apply-immediately`,
    readOnlyNotice: READ_ONLY_NOTICE,
  };
}
