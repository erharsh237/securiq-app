export const REQUIRED_MANAGED_POLICIES = [
  'arn:aws:iam::aws:policy/SecurityAudit',
  'arn:aws:iam::aws:policy/ViewOnlyAccess',
] as const;

export const VERIFIED_COLLECTOR_PERMISSIONS = [
  'ec2:DescribeRegions',
  'ec2:DescribeSecurityGroups',
  'ec2:GetEbsEncryptionByDefault',
  'iam:GetAccountSummary',
  'iam:ListUsers',
  'iam:ListMFADevices',
  'iam:ListAccessKeys',
  'iam:GetAccessKeyLastUsed',
  's3:ListAllMyBuckets',
  's3:GetBucketPublicAccessBlock',
  's3:GetBucketEncryption',
  's3:GetBucketLocation',
  's3:GetAccountPublicAccessBlock',
  'rds:DescribeDBInstances',
  'cloudtrail:DescribeTrails',
  'cloudtrail:GetTrailStatus',
] as const;

export function buildCloudFormationTemplate(securiqAwsAccountId: string): string {
  const safeAccountId = /^\d{12}$/.test(securiqAwsAccountId)
    ? securiqAwsAccountId
    : '123456789012';

  return `AWSTemplateFormatVersion: '2010-09-09'
Description: Securiq Read-Only CSPM IAM Role (SecurityAudit + ViewOnlyAccess with ExternalId)

Parameters:
  ExternalId:
    Type: String
    Description: Server-generated UUIDv4 ExternalId locked to your Securiq organization
    MinLength: 16

Resources:
  SecuriqReadOnlyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: SecuriqReadOnlyRole
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: arn:aws:iam::${safeAccountId}:root
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/SecurityAudit
        - arn:aws:iam::aws:policy/ViewOnlyAccess
      Policies:
        - PolicyName: SecuriqAccountS3PublicAccessReadOnly
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - s3:GetAccountPublicAccessBlock
                  - s3control:GetPublicAccessBlock
                Resource: '*'

Outputs:
  RoleArn:
    Description: Paste this RoleArn into Securiq (/connect)
    Value: !GetAtt SecuriqReadOnlyRole.Arn
`;
}

/**
 * Validates that the generated CloudFormation template enforces ExternalId,
 * attaches both read-only AWS managed policies, and contains no write/mutate actions.
 */
export function validateCloudFormationTemplate(yaml: string): {
  valid: boolean;
  errors: string[];
} {
  const errors: string[] = [];

  if (!yaml.includes('sts:AssumeRole')) {
    errors.push('Missing sts:AssumeRole in AssumeRolePolicyDocument.');
  }
  if (!yaml.includes('sts:ExternalId')) {
    errors.push('Missing sts:ExternalId condition in trust policy.');
  }
  for (const policy of REQUIRED_MANAGED_POLICIES) {
    if (!yaml.includes(policy)) {
      errors.push(`Missing required managed policy: ${policy}`);
    }
  }

  const forbiddenWritePatterns = [
    /\b(Put|Delete|Create|Update|Modify|Attach|Detach|Terminate|RunInstances)\w*\b/,
    /Action:\s*'\*'/,
  ];
  for (const pattern of forbiddenWritePatterns) {
    if (pattern.test(yaml)) {
      errors.push(`Forbidden write or wildcard action detected: ${pattern.source}`);
    }
  }

  return { valid: errors.length === 0, errors };
}

export function buildCloudFormationQuickCreateUrl(params: {
  templateUrl: string;
  externalId: string;
  region?: string;
}): string {
  const region = params.region || 'us-east-1';
  const query = new URLSearchParams({
    templateURL: params.templateUrl,
    stackName: 'securiq-readonly-role',
    param_ExternalId: params.externalId,
  });
  return `https://console.aws.amazon.com/cloudformation/home?region=${encodeURIComponent(
    region
  )}#/stacks/quickcreate?${query.toString()}`;
}
