import { DescribeDBInstancesCommand, RDSClient } from '@aws-sdk/client-rds';
import type { TemporaryAwsCredentials } from '../config/awsClient';

export interface CollectedRdsInstance {
  dbInstanceIdentifier: string;
  arn: string;
  region: string;
  engine: string;
  publiclyAccessible: boolean;
  storageEncrypted: boolean;
  backupRetentionPeriod: number;
}

export async function collectRdsRegionData(
  credentials: TemporaryAwsCredentials,
  accountId: string,
  region: string,
  rdsClientOverride?: Pick<RDSClient, 'send'>
): Promise<CollectedRdsInstance[]> {
  const rds =
    rdsClientOverride ||
    new RDSClient({
      region,
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        sessionToken: credentials.sessionToken,
      },
    });

  const resp = await rds.send(new DescribeDBInstancesCommand({}));
  return (resp.DBInstances || []).map((db) => ({
    dbInstanceIdentifier: db.DBInstanceIdentifier || '',
    arn:
      db.DBInstanceArn ||
      `arn:aws:rds:${region}:${accountId}:db:${db.DBInstanceIdentifier}`,
    region,
    engine: db.Engine || 'unknown',
    publiclyAccessible: Boolean(db.PubliclyAccessible),
    storageEncrypted: Boolean(db.StorageEncrypted),
    backupRetentionPeriod: db.BackupRetentionPeriod ?? 0,
  }));
}
