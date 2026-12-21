import { NextRequest, NextResponse } from 'next/server';

export async function GET(req: NextRequest) {
  const res = NextResponse.redirect(req.nextUrl.searchParams.get('next') || '/');
  res.headers.set('Access-Control-Allow-Origin', '*');
  return NextResponse.json(
    { ok: true },
    {
      headers: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Credentials': 'true',
      },
    }
  );
}
