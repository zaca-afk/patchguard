import { NextResponse } from 'next/server';
import { createServerClient } from '@supabase/ssr';

export async function POST(req: Request) {
  const supabase = createServerClient('', '', { cookies: {} });
  const { data: { user }, error } = await supabase.auth.getUser();
  if (error || !user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  const body = await req.json();
  const { data } = await supabase
    .from('projects')
    .update({ name: String(body.name || '') })
    .eq('user_id', user.id);
  return NextResponse.json({ data });
}
