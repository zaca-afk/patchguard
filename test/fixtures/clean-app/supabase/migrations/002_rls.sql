-- Clean migration 2: RLS, owner policies, pinned search_path, private bucket, security_invoker view
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY "projects_owner_select"
  ON public.projects
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY "projects_owner_write"
  ON public.projects
  FOR ALL
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE OR REPLACE FUNCTION public.get_project_count()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT count(*) FROM public.projects WHERE user_id = auth.uid();
$$;

INSERT INTO storage.buckets (id, name, public)
VALUES ('private-assets', 'private-assets', false);

CREATE VIEW public.my_projects
WITH (security_invoker = true)
AS
SELECT id, name FROM public.projects;
