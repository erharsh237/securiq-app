import type { RemediationSnippets } from './s3Fix';

const READ_ONLY_NOTICE =
  'Securiq is strictly read-only. Review and apply these snippets in your own Terraform or AWS CLI workflow, then click Verify Fix.';

export function generateSecurityGroupRemediation(params: {
  resourceArn: string;
  region: string;
  rawConfig: Record<string, unknown>;
}): RemediationSnippets {
  const groupId =
    (typeof params.rawConfig.groupId === 'string' && params.rawConfig.groupId) ||
    params.resourceArn.split('/').pop() ||
    'sg-xxxxxxxx';
  const ports = Array.isArray(params.rawConfig.exposedPublicPorts)
    ? params.rawConfig.exposedPublicPorts
    : [22];
  const firstPort = typeof ports[0] === 'number' ? ports[0] : 22;

  return {
    summary: `Remove 0.0.0.0/0 public ingress on port(s) ${ports.join(', ')} for Security Group ${groupId}.`,
    terraformHcl: `resource "aws_vpc_security_group_ingress_rule" "restricted_${groupId.replace(/[^a-zA-Z0-9_]/g, '_')}" {
  security_group_id = "${groupId}"
  cidr_ipv4         = "10.0.0.0/16" # Replace with your VPC or VPN CIDR
  from_port         = ${firstPort}
  ip_protocol       = "tcp"
  to_port           = ${firstPort}
}`,
    awsCli: `aws ec2 revoke-security-group-ingress \\
  --region ${params.region} \\
  --group-id ${groupId} \\
  --protocol tcp \\
  --port ${firstPort} \\
  --cidr 0.0.0.0/0`,
    readOnlyNotice: READ_ONLY_NOTICE,
  };
}
