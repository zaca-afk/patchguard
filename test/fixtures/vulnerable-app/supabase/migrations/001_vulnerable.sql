-- Vulnerable migration fixture (triggers PG-SQL-001..007)

-- PG-SQL-001: No ENABLE ROW LEVEL SECURITY in any migration
CREATE TABLE public.orders (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  total_cents integer NOT NULL
);

CREATE TABLE public.notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  title text
);

ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

-- PG-SQL-002: Permissive USING (true) / WITH CHECK (true)
CREATE POLICY "notes_open_write"
  ON public.notes
  FOR ALL
  TO anon
  USING (true)
  WITH CHECK (true);

-- PG-SQL-003: Client-editable user_metadata in RLS policy
CREATE POLICY "notes_admin_delete"
  ON public.notes
  FOR DELETE
  TO authenticated
  USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-- PG-SQL-004: SECURITY DEFINER without SET search_path
CREATE OR REPLACE FUNCTION public.mark_notes_checked()
RETURNS void
LANGUAGE sql
SECURITY DEFINER
AS $$
  UPDATE public.notes SET title = 'checked';
$$;

-- PG-SQL-005: Excessive GRANT ALL to anon
GRANT ALL ON TABLE public.orders TO anon;

-- PG-SQL-006: Public storage bucket insert
INSERT INTO storage.buckets (id, name, public)
VALUES ('avatars', 'avatars', true);

-- PG-SQL-007: View without security_invoker = true
CREATE VIEW public.order_summary AS
SELECT id, total_cents FROM public.orders;

-- PG-SQL-009: Dynamic SQL RPC without REVOKE EXECUTE FROM PUBLIC / anon
CREATE OR REPLACE FUNCTION public.exec_sql(query text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  EXECUTE query;
END;
$$;
