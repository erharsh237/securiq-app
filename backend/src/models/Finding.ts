export type RuleId =
  | 'IAM-01'
  | 'IAM-02'
  | 'IAM-03'
  | 'S3-01'
  | 'S3-02'
  | 'EC2-01'
  | 'EC2-02'
  | 'RDS-01'
  | 'RDS-02'
  | 'LOG-01';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type FindingStatus = 'FAIL' | 'PASS' | 'SUPPRESSED';

export interface ComplianceRuleMeta {
  id: RuleId;
  service: 'IAM' | 'S3' | 'EC2' | 'RDS' | 'CloudTrail';
  title: string;
  severity: Severity;
  soc2: string[];
  cis: string;
}

export interface EvaluatedFinding {
  ruleId: RuleId;
  resourceArn: string;
  region: string;
  status: 'FAIL' | 'PASS';
  rawConfig: Record<string, unknown>;
}

export const SEED_TOP_10_RULES: Record<RuleId, ComplianceRuleMeta> = {
  'IAM-01': {
    id: 'IAM-01',
    service: 'IAM',
    title: 'Root account MFA enabled & zero active root access keys',
    severity: 'CRITICAL',
    soc2: ['CC6.1'],
    cis: 'CIS AWS v7.1.0',
  },
  'IAM-02': {
    id: 'IAM-02',
    service: 'IAM',
    title: 'No IAM users with AdministratorAccess without MFA',
    severity: 'CRITICAL',
    soc2: ['CC6.1'],
    cis: 'CIS AWS v7.1.0',
  },
  'IAM-03': {
    id: 'IAM-03',
    service: 'IAM',
    title: 'No unused IAM access keys older than 90 days',
    severity: 'HIGH',
    soc2: ['CC6.2'],
    cis: 'CIS AWS v7.1.0',
  },
  'S3-01': {
    id: 'S3-01',
    service: 'S3',
    title: 'Account-level & bucket-level Block Public Access enabled',
    severity: 'CRITICAL',
    soc2: ['CC6.1'],
    cis: 'CIS AWS v7.1.0',
  },
  'S3-02': {
    id: 'S3-02',
    service: 'S3',
    title: 'Default server-side encryption (SSE-S3 or KMS) enabled on all buckets',
    severity: 'MEDIUM',
    soc2: ['CC6.7'],
    cis: 'CIS AWS v7.1.0',
  },
  'EC2-01': {
    id: 'EC2-01',
    service: 'EC2',
    title: 'No Security Groups open to 0.0.0.0/0 on ports 22, 3389, 5432, or 3306',
    severity: 'CRITICAL',
    soc2: ['CC6.6'],
    cis: 'CIS AWS v7.1.0',
  },
  'EC2-02': {
    id: 'EC2-02',
    service: 'EC2',
    title: 'EBS default encryption enabled per active region',
    severity: 'MEDIUM',
    soc2: ['CC6.7'],
    cis: 'CIS AWS v7.1.0',
  },
  'RDS-01': {
    id: 'RDS-01',
    service: 'RDS',
    title: 'RDS instances are not PubliclyAccessible',
    severity: 'CRITICAL',
    soc2: ['CC6.6'],
    cis: 'CIS AWS v7.1.0',
  },
  'RDS-02': {
    id: 'RDS-02',
    service: 'RDS',
    title: 'RDS automated backups and encryption at rest enabled',
    severity: 'HIGH',
    soc2: ['A1.2'],
    cis: 'CIS AWS v7.1.0',
  },
  'LOG-01': {
    id: 'LOG-01',
    service: 'CloudTrail',
    title: 'Multi-region CloudTrail logging active and writing to S3',
    severity: 'HIGH',
    soc2: ['CC7.2'],
    cis: 'CIS AWS v7.1.0',
  },
};
