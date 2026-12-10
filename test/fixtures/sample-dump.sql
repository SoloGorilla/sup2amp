-- Synthetic Supabase-style dump used by the tests. Contains no real data.
\restrict abc123

SET statement_timeout = 0;
SET client_encoding = 'UTF8';

/* block comment /* nested */ still a comment; */

CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA "extensions";
CREATE EXTENSION IF NOT EXISTS "pg_cron" WITH SCHEMA "extensions";
CREATE EXTENSION IF NOT EXISTS "pg_net" WITH SCHEMA "extensions";
CREATE EXTENSION IF NOT EXISTS "plpgsql";
CREATE EXTENSION IF NOT EXISTS "vector";

-- Supabase-managed boilerplate: counted, not judged.
CREATE TABLE auth.users (
    id uuid NOT NULL,
    email text
);
ALTER TABLE auth.users OWNER TO supabase_auth_admin;
GRANT SELECT ON TABLE auth.users TO supabase_admin;

CREATE TABLE public.profiles (
    id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    display_name text DEFAULT 'it''s; fine',
    note text DEFAULT E'back\'slash; ok'
);

CREATE TABLE public.posts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id uuid NOT NULL,
    body text
);

ALTER TABLE ONLY public.posts
    ADD CONSTRAINT posts_user_id_fkey FOREIGN KEY (user_id) REFERENCES auth.users(id);

ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;

COMMENT ON TABLE public.posts IS 'one row per post; user_id mirrors auth.users';

CREATE POLICY "own posts" ON public.posts
    FOR ALL TO authenticated
    USING (user_id = auth.uid());

CREATE POLICY "admins" ON public.posts
    FOR SELECT TO authenticated
    USING ((auth.jwt() ->> 'role') = 'admin');

CREATE POLICY "avatars are public" ON storage.objects
    FOR SELECT USING (bucket_id = 'avatars');

CREATE FUNCTION public.handle_new_user() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    AS $$
BEGIN
  INSERT INTO public.profiles (id) VALUES (new.id);
  PERFORM net.http_post(url := 'https://example.com/hook; not a split', body := '{}'::jsonb);
  RETURN new;
END;
$$;

CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

CREATE VIEW public.user_emails AS
    SELECT p.id, u.email FROM public.profiles p JOIN auth.users u ON u.id = p.id;

SELECT cron.schedule('nightly', '0 3 * * *', $job$ DELETE FROM public.posts WHERE false; $job$);

SELECT vault.create_secret('s3cr3t', 'name');

ALTER PUBLICATION supabase_realtime ADD TABLE ONLY public.posts;
ALTER PUBLICATION supabase_realtime OWNER TO postgres;

CREATE ROLE reporting NOLOGIN;

GRANT USAGE ON SCHEMA public TO postgres, anon, authenticated, service_role;
GRANT SELECT ON TABLE public.posts TO supabase_admin;

INSERT INTO storage.buckets (id, name) VALUES ('avatars', 'avatars');

COPY auth.users (id, email) FROM stdin;
00000000-0000-0000-0000-000000000001	alice@example.com
00000000-0000-0000-0000-000000000002	bob@example.com; DROP TABLE x;
\.

COPY public.posts (id, user_id, body) FROM stdin;
1	00000000-0000-0000-0000-000000000001	-- not a comment; just data
\.
