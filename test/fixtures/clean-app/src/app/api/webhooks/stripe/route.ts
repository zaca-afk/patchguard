import crypto from 'node:crypto';
import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const rawBody = await req.text();
  const sig = req.headers.get('stripe-signature') || '';
  const expected = crypto
    .createHmac('sha256', process.env.STRIPE_WEBHOOK_SECRET || '')
    .update(rawBody)
    .digest('hex');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return NextResponse.json({ error: 'Invalid signature' }, { status: 400 });
  }
  return NextResponse.json({ ok: true });
}
