export interface RemediationSnippets {
  summary: string;
  terraformHcl: string;
  awsCli: string;
  readOnlyNotice: string;
}

const READ_ONLY_NOTICE =
  'Securiq is strictly read-only. Review and apply these snippets in your own Terraform or AWS CLI workflow, then click Verify Fix.';

export function generateS3Remediation(params: {
  ruleId: 'S3-01' | 'S3-02';
  resourceArn: string;
  rawConfig: Record<string, unknown>;
}): RemediationSnippets {
  const bucketName =
    (typeof params.rawConfig.bucketName === 'string' && params.rawConfig.bucketName) ||
    params.resourceArn.replace('arn:aws:s3:::', '') ||
    'your-bucket-name';

  if (params.ruleId === 'S3-01' && params.rawConfig.scope === 'account') {
    const accountId = params.resourceArn.split(':')[4] || '123456789012';
    return {
      summary: 'Enable S3 Block Public Access at the AWS account level.',
      terraformHcl: `resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`,
      awsCli: `aws s3control put-public-access-block \\
  --account-id ${accountId} \\
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"`,
      readOnlyNotice: READ_ONLY_NOTICE,
    };
  }

  if (params.ruleId === 'S3-01') {
    const tfName = bucketName.replace(/[^a-zA-Z0-9_]/g, '_');
    return {
      summary: `Enable Block Public Access on bucket "${bucketName}".`,
      terraformHcl: `resource "aws_s3_bucket_public_access_block" "${tfName}" {
  bucket = "${bucketName}"

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`,
      awsCli: `aws s3api put-public-access-block \\
  --bucket ${bucketName} \\
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"`,
      readOnlyNotice: READ_ONLY_NOTICE,
    };
  }

  const tfName = bucketName.replace(/[^a-zA-Z0-9_]/g, '_');
  return {
    summary: `Enable default server-side encryption (SSE-S3 or KMS) on bucket "${bucketName}".`,
    terraformHcl: `resource "aws_s3_bucket_server_side_encryption_configuration" "${tfName}" {
  bucket = "${bucketName}"

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}`,
    awsCli: `aws s3api put-bucket-encryption \\
  --bucket ${bucketName} \\
  --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'`,
    readOnlyNotice: READ_ONLY_NOTICE,
  };
}
