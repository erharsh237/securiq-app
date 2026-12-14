import {
  DescribeSecurityGroupsCommand,
  EC2Client,
  GetEbsEncryptionByDefaultCommand,
} from '@aws-sdk/client-ec2';
import type { TemporaryAwsCredentials } from '../config/awsClient';

export interface CollectedSecurityGroupRule {
  fromPort: number;
  toPort: number;
  ipProtocol: string;
  cidrRanges: string[];
  ipv6Ranges: string[];
}

export interface CollectedSecurityGroup {
  groupId: string;
  groupName: string;
  vpcId?: string;
  region: string;
  arn: string;
  ingressRules: CollectedSecurityGroupRule[];
}

export interface CollectedEc2RegionData {
  region: string;
  ebsEncryptionByDefault: boolean;
  securityGroups: CollectedSecurityGroup[];
}

export async function collectEc2RegionData(
  credentials: TemporaryAwsCredentials,
  accountId: string,
  region: string,
  ec2ClientOverride?: Pick<EC2Client, 'send'>
): Promise<CollectedEc2RegionData> {
  const ec2 =
    ec2ClientOverride ||
    new EC2Client({
      region,
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        sessionToken: credentials.sessionToken,
      },
    });

  const [ebsResp, sgResp] = await Promise.all([
    ec2.send(new GetEbsEncryptionByDefaultCommand({})),
    ec2.send(new DescribeSecurityGroupsCommand({})),
  ]);

  const securityGroups: CollectedSecurityGroup[] = (sgResp.SecurityGroups || []).map((sg) => ({
    groupId: sg.GroupId || '',
    groupName: sg.GroupName || '',
    vpcId: sg.VpcId,
    region,
    arn: `arn:aws:ec2:${region}:${accountId}:security-group/${sg.GroupId}`,
    ingressRules: (sg.IpPermissions || []).map((perm) => ({
      fromPort: perm.FromPort ?? -1,
      toPort: perm.ToPort ?? -1,
      ipProtocol: perm.IpProtocol || '-1',
      cidrRanges: (perm.IpRanges || []).map((r) => r.CidrIp || '').filter(Boolean),
      ipv6Ranges: (perm.Ipv6Ranges || []).map((r) => r.CidrIpv6 || '').filter(Boolean),
    })),
  }));

  return {
    region,
    ebsEncryptionByDefault: Boolean(ebsResp.EbsEncryptionByDefault),
    securityGroups,
  };
}
