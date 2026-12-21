import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const body = await req.json();
  const query = `SELECT * FROM orders WHERE id = ${body.id}`;
  // Unauthenticated mutation + IDOR + raw SQL interpolation
  const res = await globalThis.supabase
    .from('orders')
    .delete()
    .eq('user_id', body.userId);
  return NextResponse.json({ query, res, leaked: process.env.STRIPE_SECRET_KEY });
}
