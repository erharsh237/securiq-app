import type { CollectedTrail } from '../collectors/cloudtrailCollector';
import type { EvaluatedFinding } from '../models/Finding';

export function evaluateLoggingChecks(
  accountId: string,
  trails: CollectedTrail[]
): EvaluatedFinding[] {
  const compliantTrails = trails.filter(
    (t) => t.isMultiRegionTrail && t.isLogging && Boolean(t.s3BucketName)
  );

  if (compliantTrails.length > 0) {
    return [
      {
        ruleId: 'LOG-01',
        resourceArn: compliantTrails[0].trailArn || `arn:aws:cloudtrail:global:${accountId}:trail/${compliantTrails[0].name}`,
        region: compliantTrails[0].homeRegion || 'global',
        status: 'PASS',
        rawConfig: {
          trailName: compliantTrails[0].name,
          isMultiRegionTrail: true,
          isLogging: true,
          s3BucketName: compliantTrails[0].s3BucketName,
        },
      },
    ];
  }

  return [
    {
      ruleId: 'LOG-01',
      resourceArn: `arn:aws:cloudtrail:global:${accountId}:trail/default`,
      region: 'global',
      status: 'FAIL',
      rawConfig: {
        trailsEvaluated: trails.length,
        hasActiveMultiRegionTrail: false,
      },
    },
  ];
}
