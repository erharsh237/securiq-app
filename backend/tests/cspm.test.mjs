import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  buildCloudFormationTemplate,
  validateCloudFormationTemplate,
  buildCloudFormationQuickCreateUrl,
} from '../dist/services/cloudformation.js';
import {
  assumeReadOnlyRole,
  extractAwsAccountId,
  getEnabledRegions,
} from '../dist/config/awsClient.js';
import { evaluateIamChecks } from '../dist/scanners/iamScanner.js';
import { evaluateS3Checks } from '../dist/scanners/s3Scanner.js';
import { evaluateSecurityGroupChecks } from '../dist/scanners/sgScanner.js';
import { evaluateEncryptionAndRdsChecks } from '../dist/scanners/encryptionScanner.js';
import { evaluateLoggingChecks } from '../dist/scanners/loggingScanner.js';
import {
  calculateSecuriqScore,
  groupFindingsIntoBuckets,
} from '../dist/services/scoring.js';
import { generateRemediationForFinding } from '../dist/remediation/index.js';
import {
  getAuthoritativeBillingQuote,
  verifyRazorpayCheckoutSignature,
  verifyRazorpayWebhookSignature,
} from '../dist/services/billing.js';
import { createApp } from '../dist/app.js';

test('CloudFormation template enforces ExternalId, read-only policies, and rejects write actions', () => {
  const yaml = buildCloudFormationTemplate('123456789012');
  const valid = validateCloudFormationTemplate(yaml);
  assert.equal(valid.valid, true);
  assert.deepEqual(valid.errors, []);

  const badYaml = yaml + '\n- PutBucketPolicy\n';
  const invalid = validateCloudFormationTemplate(badYaml);
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.length > 0);

  const url = buildCloudFormationQuickCreateUrl({
    templateUrl: 'https://api.securiq.co/api/aws/cloudformation.yaml',
    externalId: '11111111-1111-4111-8111-111111111111',
  });
  assert.ok(url.includes('param_ExternalId=11111111-1111-4111-8111-111111111111'));
});

test('STS AssumeRole validates inputs, handles mocked success/failure, and reads enabled regions', async () => {
  assert.equal(
    extractAwsAccountId('arn:aws:iam::987654321098:role/SecuriqReadOnlyRole'),
    '987654321098'
  );

  await assert.rejects(
    () =>
      assumeReadOnlyRole({
        roleArn: 'invalid-arn',
        externalId: '11111111-1111-4111-8111-111111111111',
      }),
    /Invalid AWS RoleArn/
  );

  const mockStsSuccess = {
    send: async (cmd) => {
      assert.equal(cmd.input.DurationSeconds, 900);
      assert.equal(cmd.input.ExternalId, '11111111-1111-4111-8111-111111111111');
      return {
        Credentials: {
          AccessKeyId: 'ASIA_MOCK_KEY',
          SecretAccessKey: 'MOCK_SECRET',
          SessionToken: 'MOCK_TOKEN',
        },
      };
    },
  };

  const creds = await assumeReadOnlyRole({
    roleArn: 'arn:aws:iam::987654321098:role/SecuriqReadOnlyRole',
    externalId: '11111111-1111-4111-8111-111111111111',
    stsClient: mockStsSuccess,
  });
  assert.equal(creds.accessKeyId, 'ASIA_MOCK_KEY');

  const mockStsFail = {
    send: async () => {
      throw new Error('AccessDenied');
    },
  };
  await assert.rejects(
    () =>
      assumeReadOnlyRole({
        roleArn: 'arn:aws:iam::987654321098:role/SecuriqReadOnlyRole',
        externalId: '11111111-1111-4111-8111-111111111111',
        stsClient: mockStsFail,
      }),
    /AccessDenied/
  );

  const regions = await getEnabledRegions(creds, 'us-east-1', {
    send: async () => ({
      Regions: [{ RegionName: 'us-east-1' }, { RegionName: 'ap-south-1' }],
    }),
  });
  assert.deepEqual(regions, ['us-east-1', 'ap-south-1']);
});

test('All 10 Seed Top 10 AWS checks evaluate FAIL and PASS states accurately', () => {
  const now = new Date('2026-12-14T00:00:00Z');

  // IAM-01, IAM-02, IAM-03
  const iamFindings = evaluateIamChecks(
    {
      accountId: '123456789012',
      rootMfaEnabled: false,
      rootAccessKeysPresent: 1,
      users: [
        {
          userName: 'alice-admin',
          arn: 'arn:aws:iam::123456789012:user/alice-admin',
          hasMfa: false,
          hasAdminAccess: true,
          accessKeys: [
            {
              accessKeyId: 'AKIAOLDKEY1',
              status: 'Active',
              lastUsedDate: '2026-01-01T00:00:00Z',
            },
          ],
        },
      ],
    },
    now
  );
  assert.equal(iamFindings.find((f) => f.ruleId === 'IAM-01')?.status, 'FAIL');
  assert.equal(iamFindings.find((f) => f.ruleId === 'IAM-02')?.status, 'FAIL');
  assert.equal(iamFindings.find((f) => f.ruleId === 'IAM-03')?.status, 'FAIL');

  // S3-01 & S3-02
  const s3Findings = evaluateS3Checks({
    accountId: '123456789012',
    accountBlockPublicAccessEnabled: true,
    buckets: [
      {
        name: 'prod-uploads',
        arn: 'arn:aws:s3:::prod-uploads',
        region: 'us-east-1',
        blockPublicAccessEnabled: false,
        defaultEncryptionEnabled: true,
        encryptionAlgorithm: 'AES256',
      },
    ],
  });
  assert.equal(
    s3Findings.find((f) => f.ruleId === 'S3-01' && f.rawConfig.scope === 'account')?.status,
    'PASS'
  );
  assert.equal(
    s3Findings.find((f) => f.ruleId === 'S3-01' && f.rawConfig.scope === 'bucket')?.status,
    'FAIL'
  );
  assert.equal(s3Findings.find((f) => f.ruleId === 'S3-02')?.status, 'PASS');

  // EC2-01
  const ec2Regions = [
    {
      region: 'us-east-1',
      ebsEncryptionByDefault: false,
      securityGroups: [
        {
          groupId: 'sg-open',
          groupName: 'web-ssh',
          region: 'us-east-1',
          arn: 'arn:aws:ec2:us-east-1:123456789012:security-group/sg-open',
          ingressRules: [
            { fromPort: 22, toPort: 22, ipProtocol: 'tcp', cidrRanges: ['0.0.0.0/0'], ipv6Ranges: [] },
          ],
        },
        {
          groupId: 'sg-safe',
          groupName: 'app-internal',
          region: 'us-east-1',
          arn: 'arn:aws:ec2:us-east-1:123456789012:security-group/sg-safe',
          ingressRules: [
            { fromPort: 443, toPort: 443, ipProtocol: 'tcp', cidrRanges: ['0.0.0.0/0'], ipv6Ranges: [] },
          ],
        },
      ],
    },
  ];
  const sgFindings = evaluateSecurityGroupChecks(ec2Regions);
  assert.equal(sgFindings.find((f) => f.resourceArn.endsWith('sg-open'))?.status, 'FAIL');
  assert.equal(sgFindings.find((f) => f.resourceArn.endsWith('sg-safe'))?.status, 'PASS');

  // EC2-02, RDS-01, RDS-02
  const encRdsFindings = evaluateEncryptionAndRdsChecks({
    accountId: '123456789012',
    ec2Regions,
    rdsInstances: [
      {
        dbInstanceIdentifier: 'prod-pg',
        arn: 'arn:aws:rds:us-east-1:123456789012:db:prod-pg',
        region: 'us-east-1',
        engine: 'postgres',
        publiclyAccessible: true,
        storageEncrypted: false,
        backupRetentionPeriod: 0,
      },
    ],
  });
  assert.equal(encRdsFindings.find((f) => f.ruleId === 'EC2-02')?.status, 'FAIL');
  assert.equal(encRdsFindings.find((f) => f.ruleId === 'RDS-01')?.status, 'FAIL');
  assert.equal(encRdsFindings.find((f) => f.ruleId === 'RDS-02')?.status, 'FAIL');

  // LOG-01
  const logPass = evaluateLoggingChecks('123456789012', [
    {
      name: 'org-trail',
      trailArn: 'arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail',
      homeRegion: 'us-east-1',
      isMultiRegionTrail: true,
      s3BucketName: 'audit-logs',
      isLogging: true,
    },
  ]);
  assert.equal(logPass[0].status, 'PASS');

  const logFail = evaluateLoggingChecks('123456789012', []);
  assert.equal(logFail[0].status, 'FAIL');
});

test('Securiq Score calculation, bucketing, and read-only remediation snippets work cleanly', () => {
  const sample = [
    { ruleId: 'IAM-01', status: 'PASS' },
    { ruleId: 'S3-01', status: 'FAIL' },
    { ruleId: 'EC2-02', status: 'FAIL' },
  ];
  const score = calculateSecuriqScore(sample);
  assert.ok(score.score > 0 && score.score < 100);
  assert.equal(score.criticalFailures, 1);

  const buckets = groupFindingsIntoBuckets(sample);
  assert.equal(buckets.criticalBlockers.length, 1);
  assert.equal(buckets.complianceGaps.length, 1);
  assert.equal(buckets.passingControls.length, 1);

  const s3Fix = generateRemediationForFinding({
    ruleId: 'S3-01',
    resourceArn: 'arn:aws:s3:::acme-bucket',
    region: 'us-east-1',
    rawConfig: { scope: 'bucket', bucketName: 'acme-bucket' },
  });
  assert.ok(s3Fix.terraformHcl.includes('acme-bucket'));
  assert.ok(s3Fix.awsCli.includes('acme-bucket'));
  assert.ok(s3Fix.readOnlyNotice.includes('strictly read-only'));
});

test('Billing quotes and Razorpay HMAC verification prevent tampering and duplicate webhooks', () => {
  const quote = getAuthoritativeBillingQuote({ planId: 'seed', currency: 'INR', interval: 'monthly' });
  assert.equal(quote?.amountMinor, 1249900);

  const secret = 'rzp_test_secret';
  const sig = crypto.createHmac('sha256', secret).update('order_1|pay_1').digest('hex');
  assert.equal(
    verifyRazorpayCheckoutSignature({ orderId: 'order_1', paymentId: 'pay_1', signature: sig, secret }),
    true
  );
  assert.equal(
    verifyRazorpayCheckoutSignature({ orderId: 'order_tampered', paymentId: 'pay_1', signature: sig, secret }),
    false
  );

  const processed = new Set();
  const body = JSON.stringify({ event: 'payment.captured' });
  const whSig = crypto.createHmac('sha256', secret).update(body).digest('hex');
  assert.deepEqual(
    verifyRazorpayWebhookSignature({ rawBody: body, signature: whSig, secret, eventId: 'evt_1', processedIds: processed }),
    { valid: true, duplicate: false }
  );
  assert.deepEqual(
    verifyRazorpayWebhookSignature({ rawBody: body, signature: whSig, secret, eventId: 'evt_1', processedIds: processed }),
    { valid: true, duplicate: true }
  );
});

test('Express API enforces authentication on all protected endpoints', async () => {
  const app = createApp();
  const server = app.listen(0);
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const health = await fetch(`${baseUrl}/health`);
    assert.equal(health.status, 200);

    for (const [method, path] of [
      ['GET', '/api/aws/onboarding'],
      ['GET', '/api/findings'],
      ['POST', '/api/scan'],
      ['GET', '/api/report/summary'],
      ['GET', '/api/billing/plans'],
    ]) {
      const res = await fetch(`${baseUrl}${path}`, { method });
      assert.equal(res.status, 401, `${method} ${path} must reject unauthenticated requests`);
    }
  } finally {
    server.close();
  }
});
