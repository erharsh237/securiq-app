import { AssumeRoleCommand, STSClient } from '@aws-sdk/client-sts';
import { DescribeRegionsCommand, EC2Client } from '@aws-sdk/client-ec2';

export interface TemporaryAwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  expiration?: Date;
}

export interface AssumeRoleInput {
  roleArn: string;
  externalId: string;
  region?: string;
  stsClient?: Pick<STSClient, 'send'>;
}

const ROLE_ARN_REGEX = /^arn:aws:iam::(\d{12}):role\/.+$/;
const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function extractAwsAccountId(roleArn: string): string | null {
  const match = ROLE_ARN_REGEX.exec(roleArn.trim());
  return match ? match[1] : null;
}

/**
 * Assumes a customer's read-only IAM Role using ExternalId and DurationSeconds=900.
 * Temporary credentials are returned in memory only and never logged.
 */
export async function assumeReadOnlyRole(
  input: AssumeRoleInput
): Promise<TemporaryAwsCredentials> {
  const roleArn = input.roleArn.trim();
  const externalId = input.externalId.trim();

  if (!ROLE_ARN_REGEX.test(roleArn)) {
    throw new Error('Invalid AWS RoleArn format.');
  }
  if (!UUID_REGEX.test(externalId)) {
    throw new Error('Invalid ExternalId format.');
  }

  const sts =
    input.stsClient ||
    new STSClient({ region: input.region || process.env.AWS_REGION || 'us-east-1' });

  const response = await sts.send(
    new AssumeRoleCommand({
      RoleArn: roleArn,
      RoleSessionName: 'securiq-cspm-scan',
      ExternalId: externalId,
      DurationSeconds: 900,
    })
  );

  const creds = response.Credentials;
  if (!creds?.AccessKeyId || !creds?.SecretAccessKey || !creds?.SessionToken) {
    throw new Error('STS AssumeRole returned incomplete credentials.');
  }

  return {
    accessKeyId: creds.AccessKeyId,
    secretAccessKey: creds.SecretAccessKey,
    sessionToken: creds.SessionToken,
    expiration: creds.Expiration,
  };
}

/**
 * Queries ec2:DescribeRegions(AllRegions=false) to return only enabled regions.
 */
export async function getEnabledRegions(
  credentials: TemporaryAwsCredentials,
  defaultRegion = 'us-east-1',
  ec2ClientOverride?: Pick<EC2Client, 'send'>
): Promise<string[]> {
  const ec2 =
    ec2ClientOverride ||
    new EC2Client({
      region: defaultRegion,
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        sessionToken: credentials.sessionToken,
      },
    });

  const resp = await ec2.send(new DescribeRegionsCommand({ AllRegions: false }));
  const regions = (resp.Regions || [])
    .map((r) => r.RegionName)
    .filter((name): name is string => Boolean(name));

  return regions.length > 0 ? regions : [defaultRegion];
}
