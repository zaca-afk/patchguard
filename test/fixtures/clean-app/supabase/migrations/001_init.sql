-- Clean migration 1: table creation (RLS enabled in 002_rls.sql to verify cross-migration analysis)
CREATE TABLE public.projects (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  name text NOT NULL
);
