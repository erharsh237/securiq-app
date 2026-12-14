import {
  GetAccountSummaryCommand,
  GetAccessKeyLastUsedCommand,
  IAMClient,
  ListAccessKeysCommand,
  ListAttachedUserPoliciesCommand,
  ListMFADevicesCommand,
  ListUsersCommand,
} from '@aws-sdk/client-iam';
import type { TemporaryAwsCredentials } from '../config/awsClient';

export interface CollectedIamUser {
  userName: string;
  arn: string;
  hasMfa: boolean;
  hasAdminAccess: boolean;
  accessKeys: Array<{
    accessKeyId: string;
    status: string;
    createDate?: string;
    lastUsedDate?: string | null;
  }>;
}

export interface CollectedIamData {
  accountId: string;
  rootMfaEnabled: boolean;
  rootAccessKeysPresent: number;
  users: CollectedIamUser[];
}

export async function collectIamData(
  credentials: TemporaryAwsCredentials,
  accountId: string,
  iamClientOverride?: Pick<IAMClient, 'send'>
): Promise<CollectedIamData> {
  const iam =
    iamClientOverride ||
    new IAMClient({
      region: 'us-east-1',
      credentials: {
        accessKeyId: credentials.accessKeyId,
        secretAccessKey: credentials.secretAccessKey,
        sessionToken: credentials.sessionToken,
      },
    });

  const summaryResp = await iam.send(new GetAccountSummaryCommand({}));
  const summaryMap = summaryResp.SummaryMap || {};
  const rootMfaEnabled = (summaryMap.AccountMFAEnabled ?? 0) >= 1;
  const rootAccessKeysPresent = summaryMap.AccountAccessKeysPresent ?? 0;

  const usersResp = await iam.send(new ListUsersCommand({}));
  const rawUsers = usersResp.Users || [];

  const users: CollectedIamUser[] = await Promise.all(
    rawUsers.map(async (u) => {
      const userName = u.UserName || '';
      const arn = u.Arn || `arn:aws:iam::${accountId}:user/${userName}`;

      const [mfaResp, policiesResp, keysResp] = await Promise.all([
        iam.send(new ListMFADevicesCommand({ UserName: userName })),
        iam.send(new ListAttachedUserPoliciesCommand({ UserName: userName })),
        iam.send(new ListAccessKeysCommand({ UserName: userName })),
      ]);

      const hasMfa = (mfaResp.MFADevices || []).length > 0;
      const hasAdminAccess = (policiesResp.AttachedPolicies || []).some(
        (p) =>
          p.PolicyArn === 'arn:aws:iam::aws:policy/AdministratorAccess' ||
          p.PolicyName === 'AdministratorAccess'
      );

      const accessKeys = await Promise.all(
        (keysResp.AccessKeyMetadata || []).map(async (k) => {
          const accessKeyId = k.AccessKeyId || '';
          let lastUsedDate: string | null = null;
          if (accessKeyId) {
            const lastUsedResp = await iam.send(
              new GetAccessKeyLastUsedCommand({ AccessKeyId: accessKeyId })
            );
            lastUsedDate = lastUsedResp.AccessKeyLastUsed?.LastUsedDate
              ? lastUsedResp.AccessKeyLastUsed.LastUsedDate.toISOString()
              : null;
          }
          return {
            accessKeyId,
            status: k.Status || 'Inactive',
            createDate: k.CreateDate ? k.CreateDate.toISOString() : undefined,
            lastUsedDate,
          };
        })
      );

      return {
        userName,
        arn,
        hasMfa,
        hasAdminAccess,
        accessKeys,
      };
    })
  );

  return {
    accountId,
    rootMfaEnabled,
    rootAccessKeysPresent,
    users,
  };
}
