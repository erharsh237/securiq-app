import {
  GetBucketEncryptionCommand,
  GetBucketLocationCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import {
  GetPublicAccessBlockCommand as GetAccountPabCommand,
  S3ControlClient,
} from '@aws-sdk/client-s3-control';
import type { TemporaryAwsCredentials } from '../config/awsClient';

export interface CollectedS3Bucket {
  name: string;
  arn: string;
  region: string;
  blockPublicAccessEnabled: boolean;
  defaultEncryptionEnabled: boolean;
  encryptionAlgorithm: string | null;
}

export interface CollectedS3Data {
  accountId: string;
  accountBlockPublicAccessEnabled: boolean;
  buckets: CollectedS3Bucket[];
}

export async function collectS3Data(
  credentials: TemporaryAwsCredentials,
  accountId: string,
  defaultRegion = 'us-east-1',
  s3ClientOverride?: Pick<S3Client, 'send'>
): Promise<CollectedS3Data> {
  const s3 =
    s3ClientOverride ||
    new S3Client({
      region: defaultRegion,
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        sessionToken: credentials.sessionToken,
      },
    });

  let accountBlockPublicAccessEnabled = false;
  try {
    if (!s3ClientOverride) {
      const s3Control = new S3ControlClient({
        region: defaultRegion,
        credentials: {
          accessKeyId: credentials.accessKeyId,
          secretAccessKey: credentials.secretAccessKey,
          sessionToken: credentials.sessionToken,
        },
      });
      const acctPab = await s3Control.send(new GetAccountPabCommand({ AccountId: accountId }));
      const cfg = acctPab.PublicAccessBlockConfiguration;
      accountBlockPublicAccessEnabled = Boolean(
        cfg?.BlockPublicAcls &&
          cfg?.BlockPublicPolicy &&
          cfg?.IgnorePublicAcls &&
          cfg?.RestrictPublicBuckets
      );
    }
  } catch {
    accountBlockPublicAccessEnabled = false;
  }

  const listResp = await s3.send(new ListBucketsCommand({}));
  const rawBuckets = listResp.Buckets || [];

  const buckets: CollectedS3Bucket[] = await Promise.all(
    rawBuckets.map(async (b) => {
      const name = b.Name || '';
      let region = defaultRegion;
      try {
        const loc = await s3.send(new GetBucketLocationCommand({ Bucket: name }));
        region = loc.LocationConstraint || 'us-east-1';
      } catch {
        region = defaultRegion;
      }

      let blockPublicAccessEnabled = false;
      try {
        const pab = await s3.send(new GetPublicAccessBlockCommand({ Bucket: name }));
        const cfg = pab.PublicAccessBlockConfiguration;
        blockPublicAccessEnabled = Boolean(
          cfg?.BlockPublicAcls &&
            cfg?.BlockPublicPolicy &&
            cfg?.IgnorePublicAcls &&
            cfg?.RestrictPublicBuckets
        );
      } catch {
        blockPublicAccessEnabled = false;
      }

      let defaultEncryptionEnabled = false;
      let encryptionAlgorithm: string | null = null;
      try {
        const enc = await s3.send(new GetBucketEncryptionCommand({ Bucket: name }));
        const rule = enc.ServerSideEncryptionConfiguration?.Rules?.[0];
        const algo = rule?.ApplyServerSideEncryptionByDefault?.SSEAlgorithm;
        if (algo) {
          defaultEncryptionEnabled = true;
          encryptionAlgorithm = algo;
        }
      } catch {
        defaultEncryptionEnabled = false;
      }

      return {
        name,
        arn: `arn:aws:s3:::${name}`,
        region,
        blockPublicAccessEnabled,
        defaultEncryptionEnabled,
        encryptionAlgorithm,
      };
    })
  );

  return {
    accountId,
    accountBlockPublicAccessEnabled,
    buckets,
  };
}
