import { createServerClient } from '@supabase/ssr';

export default async function DashboardPage() {
  const supabase = createServerClient('', '', { cookies: {} });
  const { data } = await supabase.auth.getSession();
  const html = data?.session ? '<b>hi</b>' : '';
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
