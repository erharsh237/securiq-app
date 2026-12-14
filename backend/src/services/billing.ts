import crypto from 'node:crypto';
import type { PlanTier } from '../middleware/auth';

export type SupportedCurrency = 'INR' | 'USD';
export type BillingInterval = 'monthly' | 'annual';

export interface BillingQuote {
  planId: Exclude<PlanTier, 'free'>;
  currency: SupportedCurrency;
  interval: BillingInterval;
  amountMajor: number;
  amountMinor: number;
}

const AUTHORITATIVE_PRICES: Record<
  Exclude<PlanTier, 'free'>,
  Record<SupportedCurrency, { monthly: number; annual: number }>
> = {
  seed: {
    INR: { monthly: 12499, annual: 119988 },
    USD: { monthly: 149, annual: 1428 },
  },
  scale: {
    INR: { monthly: 32999, annual: 316788 },
    USD: { monthly: 399, annual: 3828 },
  },
};

export function getAuthoritativeBillingQuote(params: {
  planId: string;
  currency?: string;
  interval?: string;
}): BillingQuote | null {
  const planId = params.planId as Exclude<PlanTier, 'free'>;
  if (planId !== 'seed' && planId !== 'scale') {
    return null;
  }

  const currency: SupportedCurrency = params.currency === 'INR' ? 'INR' : 'USD';
  const interval: BillingInterval = params.interval === 'annual' ? 'annual' : 'monthly';
  const amountMajor = AUTHORITATIVE_PRICES[planId][currency][interval];

  return {
    planId,
    currency,
    interval,
    amountMajor,
    amountMinor: amountMajor * 100,
  };
}

export function verifyRazorpayCheckoutSignature(params: {
  orderId: string;
  paymentId: string;
  signature: string;
  secret: string;
}): boolean {
  if (!params.orderId || !params.paymentId || !params.signature || !params.secret) {
    return false;
  }
  const expected = crypto
    .createHmac('sha256', params.secret)
    .update(`${params.orderId}|${params.paymentId}`)
    .digest('hex');

  const expectedBuf = Buffer.from(expected, 'utf8');
  const actualBuf = Buffer.from(params.signature, 'utf8');
  if (expectedBuf.length !== actualBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

export function verifyRazorpayWebhookSignature(params: {
  rawBody: string;
  signature: string;
  secret: string;
  eventId?: string;
  processedIds?: Set<string>;
}): { valid: boolean; duplicate: boolean } {
  if (!params.rawBody || !params.signature || !params.secret) {
    return { valid: false, duplicate: false };
  }

  const expected = crypto
    .createHmac('sha256', params.secret)
    .update(params.rawBody)
    .digest('hex');

  const expectedBuf = Buffer.from(expected, 'utf8');
  const actualBuf = Buffer.from(params.signature, 'utf8');
  if (expectedBuf.length !== actualBuf.length) {
    return { valid: false, duplicate: false };
  }

  const valid = crypto.timingSafeEqual(expectedBuf, actualBuf);
  if (!valid) {
    return { valid: false, duplicate: false };
  }

  if (params.eventId && params.processedIds) {
    if (params.processedIds.has(params.eventId)) {
      return { valid: true, duplicate: true };
    }
    params.processedIds.add(params.eventId);
  }

  return { valid: true, duplicate: false };
}
