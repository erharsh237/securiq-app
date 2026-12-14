import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { getSupabaseAdmin } from '../config/supabase';
import { requireAuth, type AuthenticatedRequest, type PlanTier } from '../middleware/auth';
import {
  getAuthoritativeBillingQuote,
  verifyRazorpayCheckoutSignature,
  verifyRazorpayWebhookSignature,
} from '../services/billing';

const router = Router();
const processedWebhookEvents = new Set<string>();

const createOrderSchema = z.object({
  planId: z.enum(['seed', 'scale']),
  currency: z.enum(['INR', 'USD']).default('USD'),
  interval: z.enum(['monthly', 'annual']).default('monthly'),
});

const verifySchema = z.object({
  planId: z.enum(['seed', 'scale']),
  razorpay_order_id: z.string().min(4),
  razorpay_payment_id: z.string().min(4),
  razorpay_signature: z.string().min(10),
});

router.get('/plans', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  return res.json({
    currentPlan: req.auth!.planTier,
    plans: [
      { id: 'free', name: 'Free', INR: { monthly: 0, annual: 0 }, USD: { monthly: 0, annual: 0 } },
      { id: 'seed', name: 'Seed', INR: { monthly: 12499, annual: 119988 }, USD: { monthly: 149, annual: 1428 } },
      { id: 'scale', name: 'Scale', INR: { monthly: 32999, annual: 316788 }, USD: { monthly: 399, annual: 3828 } },
    ],
  });
});

router.post('/create-order', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const parsed = createOrderSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid billing order request.' });
  }

  const quote = getAuthoritativeBillingQuote(parsed.data);
  if (!quote) {
    return res.status(400).json({ error: 'Invalid plan selected.' });
  }

  const keyId = process.env.RAZORPAY_KEY_ID || '';
  const keySecret = process.env.RAZORPAY_KEY_SECRET || '';
  if (!keyId || !keySecret || keyId.includes('xxxx')) {
    return res.status(503).json({
      code: 'RAZORPAY_NOT_CONFIGURED',
      error: 'Razorpay credentials are not configured in backend/.env.',
      quote,
    });
  }

  try {
    const auth = Buffer.from(`${keyId}:${keySecret}`).toString('base64');
    const resp = await fetch('https://api.razorpay.com/v1/orders', {
      method: 'POST',
      headers: {
        Authorization: `Basic ${auth}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        amount: quote.amountMinor,
        currency: quote.currency,
        receipt: `sq_${req.auth!.orgId.slice(0, 8)}_${Date.now()}`.slice(0, 40),
        notes: {
          orgId: req.auth!.orgId,
          planId: quote.planId,
          interval: quote.interval,
        },
      }),
    });

    const data = (await resp.json()) as { id?: string; amount?: number; currency?: string; error?: { description?: string } };
    if (!resp.ok || !data.id) {
      return res.status(resp.status).json({
        error: data?.error?.description || 'Failed to create Razorpay order.',
      });
    }

    return res.json({
      keyId,
      orderId: data.id,
      amount: data.amount,
      currency: data.currency,
      quote,
    });
  } catch {
    return res.status(502).json({ error: 'Unable to reach Razorpay API.' });
  }
});

router.post('/verify', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const parsed = verifySchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid payment verification payload.' });
  }

  const secret = process.env.RAZORPAY_KEY_SECRET || '';
  if (!secret || secret.includes('your_razorpay_secret')) {
    return res.status(503).json({
      code: 'RAZORPAY_NOT_CONFIGURED',
      error: 'Razorpay secret is not configured.',
    });
  }

  const valid = verifyRazorpayCheckoutSignature({
    orderId: parsed.data.razorpay_order_id,
    paymentId: parsed.data.razorpay_payment_id,
    signature: parsed.data.razorpay_signature,
    secret,
  });

  if (!valid) {
    return res.status(400).json({ verified: false, error: 'Invalid payment signature.' });
  }

  const admin = getSupabaseAdmin();
  const { error } = await admin
    .from('organizations')
    .update({
      plan_tier: parsed.data.planId as PlanTier,
      updated_at: new Date().toISOString(),
    })
    .eq('id', req.auth!.orgId);

  if (error) {
    return res.status(500).json({ error: 'Payment verified, but failed to update plan tier.' });
  }

  return res.json({
    verified: true,
    planTier: parsed.data.planId,
  });
});

router.post('/webhook', async (req: Request, res: Response) => {
  const secret = process.env.RAZORPAY_WEBHOOK_SECRET || '';
  if (!secret || secret.includes('your_razorpay_webhook_secret')) {
    return res.status(503).json({
      code: 'RAZORPAY_WEBHOOK_NOT_CONFIGURED',
      error: 'Razorpay webhook secret is not configured.',
    });
  }

  const rawBody =
    (req as Request & { rawBody?: string }).rawBody || JSON.stringify(req.body || {});
  const signature = String(req.headers['x-razorpay-signature'] || '');
  const eventId = req.headers['x-razorpay-event-id']
    ? String(req.headers['x-razorpay-event-id'])
    : undefined;

  const verification = verifyRazorpayWebhookSignature({
    rawBody,
    signature,
    secret,
    eventId,
    processedIds: processedWebhookEvents,
  });

  if (!verification.valid) {
    return res.status(400).json({ error: 'Invalid webhook signature.' });
  }
  if (verification.duplicate) {
    return res.json({ received: true, duplicate: true });
  }

  const eventName = String(req.body?.event || '');
  const notes = req.body?.payload?.payment?.entity?.notes || req.body?.payload?.subscription?.entity?.notes || {};
  const orgId = typeof notes.orgId === 'string' ? notes.orgId : null;
  const planId = notes.planId === 'seed' || notes.planId === 'scale' ? notes.planId : null;

  if (orgId && (eventName === 'payment.captured' || eventName === 'subscription.charged') && planId) {
    const admin = getSupabaseAdmin();
    await admin
      .from('organizations')
      .update({ plan_tier: planId, updated_at: new Date().toISOString() })
      .eq('id', orgId);
  } else if (orgId && eventName === 'subscription.cancelled') {
    const admin = getSupabaseAdmin();
    await admin
      .from('organizations')
      .update({ plan_tier: 'free', trust_page_enabled: false, updated_at: new Date().toISOString() })
      .eq('id', orgId);
  }

  return res.json({ received: true, event: eventName });
});

export default router;
