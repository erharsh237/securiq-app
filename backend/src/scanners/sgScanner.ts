import type { CollectedEc2RegionData } from '../collectors/ec2Collector';
import type { EvaluatedFinding } from '../models/Finding';

const SENSITIVE_PORTS = [22, 3389, 5432, 3306];

function ruleExposesSensitivePort(
  fromPort: number,
  toPort: number,
  ipProtocol: string
): number[] {
  if (ipProtocol === '-1') {
    return [...SENSITIVE_PORTS];
  }
  if (fromPort < 0 || toPort < 0) return [];
  return SENSITIVE_PORTS.filter((port) => port >= fromPort && port <= toPort);
}

export function evaluateSecurityGroupChecks(
  regionDataList: CollectedEc2RegionData[]
): EvaluatedFinding[] {
  const findings: EvaluatedFinding[] = [];

  for (const regionData of regionDataList) {
    for (const sg of regionData.securityGroups) {
      const exposedPorts = new Set<number>();

      for (const rule of sg.ingressRules) {
        const isPublic =
          rule.cidrRanges.includes('0.0.0.0/0') || rule.ipv6Ranges.includes('::/0');
        if (!isPublic) continue;

        for (const p of ruleExposesSensitivePort(
          rule.fromPort,
          rule.toPort,
          rule.ipProtocol
        )) {
          exposedPorts.add(p);
        }
      }

      const exposedList = Array.from(exposedPorts).sort((a, b) => a - b);
      findings.push({
        ruleId: 'EC2-01',
        resourceArn: sg.arn,
        region: sg.region,
        status: exposedList.length === 0 ? 'PASS' : 'FAIL',
        rawConfig: {
          groupId: sg.groupId,
          groupName: sg.groupName,
          vpcId: sg.vpcId ?? null,
          exposedPublicPorts: exposedList,
        },
      });
    }
  }

  return findings;
}
