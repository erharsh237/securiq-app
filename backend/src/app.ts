import 'dotenv/config';
import cors from 'cors';
import express, { type Request, type Response } from 'express';
import awsAccountsRouter from './routes/awsAccounts';
import billingRouter from './routes/billing';
import findingsRouter from './routes/findings';
import fixRouter from './routes/fix';
import organizationsRouter from './routes/organizations';
import reportRouter from './routes/report';
import scanRouter from './routes/scan';

export function createApp() {
  const app = express();

  const allowedOrigins = (process.env.FRONTEND_URL || 'http://localhost:6001,http://localhost:5173')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (!allowedOrigins.includes('http://localhost:6001')) {
    allowedOrigins.push('http://localhost:6001');
  }

  app.use(
    cors({
      origin: allowedOrigins,
      credentials: true,
    })
  );

  // Preserve rawBody for Razorpay webhook signature verification in Phase 8
  app.use(
    express.json({
      verify: (req, _res, buf) => {
        (req as Request & { rawBody?: string }).rawBody = buf.toString('utf8');
      },
    })
  );

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ ok: true, service: 'securiq-backend', version: '1.0.0' });
  });

  app.use('/api/organizations', organizationsRouter);
  app.use('/api/aws', awsAccountsRouter);
  app.use('/api/billing', billingRouter);
  app.use('/api/scan', scanRouter);
  app.use('/api/findings', findingsRouter);
  app.use('/api/fix', fixRouter);
  app.use('/api/report', reportRouter);

  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 6002);
  const app = createApp();
  app.listen(port, () => {
    console.log(`Securiq backend listening on http://localhost:${port}`);
  });
}
