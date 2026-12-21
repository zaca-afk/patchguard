'use client';

import { createClient } from '@supabase/supabase-js';

export function AdminWidget() {
  const client = createClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
  );
  return client ? 'ready' : 'idle';
}
