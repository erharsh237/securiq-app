import type { RuleId } from '../models/Finding';
import { generateEncryptionAndRdsRemediation } from './encryptionFix';
import { generateS3Remediation, type RemediationSnippets } from './s3Fix';
import { generateSecurityGroupRemediation } from './sgFix';

const READ_ONLY_NOTICE =
  'Securiq is strictly read-only. Review and apply these snippets in your own Terraform or AWS CLI workflow, then click Verify Fix.';

export function generateRemediationForFinding(params: {
  ruleId: RuleId;
  resourceArn: string;
  region: string;
  rawConfig: Record<string, unknown>;
}): RemediationSnippets {
  switch (params.ruleId) {
    case 'S3-01':
    case 'S3-02':
      return generateS3Remediation({
        ruleId: params.ruleId,
        resourceArn: params.resourceArn,
        rawConfig: params.rawConfig,
      });
    case 'EC2-01':
      return generateSecurityGroupRemediation({
        resourceArn: params.resourceArn,
        region: params.region,
        rawConfig: params.rawConfig,
      });
    case 'EC2-02':
    case 'RDS-01':
    case 'RDS-02':
      return generateEncryptionAndRdsRemediation({
        ruleId: params.ruleId,
        region: params.region,
        rawConfig: params.rawConfig,
      });
    case 'IAM-01':
      return {
        summary: 'Enable MFA on the AWS root account and delete any active root access keys.',
        terraformHcl: `# Root account MFA and root access key deletion must be performed in AWS Console / CLI:
# Manage IAM users and roles via Terraform instead of root credentials.`,
        awsCli: `aws iam get-account-summary
# Sign into AWS Root Account -> Security Credentials -> Assign MFA device & Delete root access keys`,
        readOnlyNotice: READ_ONLY_NOTICE,
      };
    case 'IAM-02': {
      const userName =
        (typeof params.rawConfig.userName === 'string' && params.rawConfig.userName) ||
        'admin-user';
      return {
        summary: `Enable MFA for administrator IAM user "${userName}" or migrate to IAM Identity Center.`,
        terraformHcl: `# Prefer AWS IAM Identity Center (SSO) permission sets over long-lived IAM admin users.`,
        awsCli: `aws iam list-mfa-devices --user-name ${userName}
aws iam enable-mfa-device --user-name ${userName} --serial-number <MFA_SERIAL> --authentication-code1 <CODE1> --authentication-code2 <CODE2>`,
        readOnlyNotice: READ_ONLY_NOTICE,
      };
    }
    case 'IAM-03': {
      const userName =
        (typeof params.rawConfig.userName === 'string' && params.rawConfig.userName) ||
        'iam-user';
      const keyId =
        (typeof params.rawConfig.accessKeyId === 'string' && params.rawConfig.accessKeyId) ||
        'AKIA...';
      return {
        summary: `Deactivate and delete unused IAM access key "${keyId}" (older than 90 days) for "${userName}".`,
        terraformHcl: `# Remove static aws_iam_access_key resources and migrate workloads to IAM Roles.`,
        awsCli: `aws iam update-access-key --user-name ${userName} --access-key-id ${keyId} --status Inactive
aws iam delete-access-key --user-name ${userName} --access-key-id ${keyId}`,
        readOnlyNotice: READ_ONLY_NOTICE,
      };
    }
    case 'LOG-01':
      return {
        summary: 'Enable an active multi-region CloudTrail trail delivering logs to a secured S3 bucket.',
        terraformHcl: `resource "aws_cloudtrail" "securiq_audit_trail" {
  name                          = "securiq-org-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
}`,
        awsCli: `aws cloudtrail create-trail --name securiq-org-trail --s3-bucket-name <CLOUDTRAIL_BUCKET> --is-multi-region-trail --include-global-service-events
aws cloudtrail start-logging --name securiq-org-trail`,
        readOnlyNotice: READ_ONLY_NOTICE,
      };
  }
}
