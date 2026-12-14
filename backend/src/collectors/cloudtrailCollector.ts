import {
  CloudTrailClient,
  DescribeTrailsCommand,
  GetTrailStatusCommand,
} from '@aws-sdk/client-cloudtrail';
import type { TemporaryAwsCredentials } from '../config/awsClient';

export interface CollectedTrail {
  name: string;
  trailArn: string;
  homeRegion: string;
  isMultiRegionTrail: boolean;
  s3BucketName: string | null;
  isLogging: boolean;
}

export async function collectCloudTrailData(
  credentials: TemporaryAwsCredentials,
  region = 'us-east-1',
  ctClientOverride?: Pick<CloudTrailClient, 'send'>
): Promise<CollectedTrail[]> {
  const ct =
    ctClientOverride ||
    new CloudTrailClient({
      region,
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        sessionToken: credentials.sessionToken,
      },
    });

  const resp = await ct.send(new DescribeTrailsCommand({ includeShadowTrails: true }));
  const rawTrails = resp.trailList || [];

  return Promise.all(
    rawTrails.map(async (trail) => {
      const trailArn = trail.TrailARN || trail.Name || '';
      let isLogging = false;
      try {
        if (trailArn) {
          const statusResp = await ct.send(new GetTrailStatusCommand({ Name: trailArn }));
          isLogging = Boolean(statusResp.IsLogging);
        }
      } catch {
        isLogging = false;
      }

      return {
        name: trail.Name || '',
        trailArn,
        homeRegion: trail.HomeRegion || region,
        isMultiRegionTrail: Boolean(trail.IsMultiRegionTrail),
        s3BucketName: trail.S3BucketName || null,
        isLogging,
      };
    })
  );
}
