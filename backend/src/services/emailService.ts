import type { PlanTier } from '../middleware/auth';

export interface OnboardingEmailResult {
  sent: boolean;
  providerId?: string;
  reason?: string;
}

export async function sendPaidOnboardingEmail(params: {
  toEmail: string;
  tempPassword: string;
  planTier: Exclude<PlanTier, 'free'>;
  appLoginUrl: string;
}): Promise<OnboardingEmailResult> {
  const apiKey = process.env.RESEND_API_KEY || '';
  const fromAddress = process.env.EMAIL_FROM || 'Securiq <onboarding@securiq.co>';

  if (!apiKey || apiKey.includes('your_resend_api_key')) {
    return { sent: false, reason: 'RESEND_NOT_CONFIGURED' };
  }

  const planLabel = params.planTier === 'scale' ? 'Scale' : 'Seed';
  const subject = `Your Securiq ${planLabel} workspace is ready`;

  const html = `
    <div style="font-family: Inter, -apple-system, BlinkMacSystemFont, sans-serif; max-width: 560px; margin: 0 auto; color: #0f172a; line-height: 1.6;">
      <h2 style="margin-bottom: 8px;">Welcome to Securiq (${planLabel})</h2>
      <p>Your payment is confirmed and your Securiq workspace has been provisioned.</p>
      <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin: 20px 0;">
        <p style="margin: 0 0 8px;"><strong>Login URL:</strong> <a href="${params.appLoginUrl}">${params.appLoginUrl}</a></p>
        <p style="margin: 0 0 8px;"><strong>Account Email:</strong> ${params.toEmail}</p>
        <p style="margin: 0;"><strong>One-Time Password:</strong> <code style="background: #e2e8f0; padding: 2px 6px; border-radius: 4px;">${params.tempPassword}</code></p>
      </div>
      <p style="font-size: 14px; color: #475569;">
        For your security, this temporary password is valid for first-time sign-in only. You will be prompted to set a new password immediately upon logging in, followed by connecting your AWS account read-only.
      </p>
    </div>
  `;

  const text = [
    `Welcome to Securiq (${planLabel})`,
    '',
    `Login URL: ${params.appLoginUrl}`,
    `Account Email: ${params.toEmail}`,
    `One-Time Password: ${params.tempPassword}`,
    '',
    'This temporary password is for first-time sign-in only. You will be asked to change your password immediately after logging in.',
  ].join('\n');

  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: fromAddress,
      to: [params.toEmail],
      subject,
      html,
      text,
    }),
  });

  const data = (await resp.json().catch(() => ({}))) as { id?: string; message?: string };
  if (!resp.ok) {
    return { sent: false, reason: data?.message || 'RESEND_API_ERROR' };
  }

  return { sent: true, providerId: data.id };
}
