# Supabase to Amplify Gen 3: what the rules are based on

Research date: 2026-12-04, plus later spot checks. Amplify Gen 3 is new and its documentation is still changing, so re-check anything you depend on. Labels:

- **Documented**: stated in AWS documentation.
- **Reported**: observed in an independent hands-on test or article; not confirmed by AWS.
- **Unverified**: we found no statement either way. Rules built on these are `review`, never "supported".

## Sources

AWS documentation (user guide):

- Overview: https://docs.aws.amazon.com/amplify/latest/userguide/welcome.html
- Backend, Postgres 17, migrations, RLS, Data API: https://docs.aws.amazon.com/amplify/latest/userguide/deploy-backend.html
- PostgreSQL differences, time-outs, reserved schemas: https://docs.aws.amazon.com/amplify/latest/userguide/backend-postgres.md
- Database features and extensions: https://docs.aws.amazon.com/amplify/latest/userguide/backend-database.md
- Auth and where users are stored: https://docs.aws.amazon.com/amplify/latest/userguide/backend-auth.md
- Creating and importing users: https://docs.aws.amazon.com/amplify/latest/userguide/backend-users.md
- Server logic, scheduling, S3: https://docs.aws.amazon.com/amplify/latest/userguide/backend-server-logic.md
- Open-source SDKs (Apache-2.0): https://github.com/aws-amplifygen3/amplifygen3

Independent:

- Hands-on test moving two Supabase sample apps to Amplify's local environment (Dati Labs, DEV Community, 2026-12-04): https://dev.to/dati-labs/reinvent-2026-um-app-feito-com-supabase-consegue-ir-para-o-novo-amplify-3p69

## Facts behind the rules

| Rule | Claim | Label |
| --- | --- | --- |
| `AUTH-FK`, `AUTH-REF`, `AUTH-DATA` | Users live in `auth."user"` with text ids; tables may reference `auth."user"(id)`; users can only be created or changed through the Amplify CLI or the server-admin API | Documented |
| `AUTH-FK` | User ids are `text`, so `uuid` user id columns have to become `text` in the migrated schema | Documented (id type), Reported (schema change needed) |
| `AUTH-DATA` | Existing passwords cannot be migrated | Documented |
| `AUTH-TRIGGER`, `AUTH-TRIGGER-FN` | There is no trigger support on `auth."user"`; the hands-on test got `permission denied for table user` | Documented, confirmed by the hands-on test |
| `AUTH-TRIGGER-FN` | Supabase sign-up hooks read `new.raw_user_meta_data`; a dump of only `public` contains the function but not the trigger on `auth.users` | Inferred from how pg_dump limits a dump to the chosen schemas |
| `ROLE-DDL` | `CREATE ROLE` is not allowed; the roles are `anon`, `authenticated`, `service_role` | Documented |
| `GRANT-MISSING` | Every table needs an explicit `grant ... to authenticated`; otherwise `permission denied`. Only `public` is checked, because it is the schema apps normally read through the Data API | Reported |
| `GRANT-ROLE` | Only the built-in roles exist; grants to other Supabase roles are meaningless | Inferred from the role list |
| `STORAGE` | S3 is offered as an integration; no equivalent of the Supabase Storage API, buckets or storage policies was found | Documented (S3 integration), Unverified (the rest) |
| `REALTIME` | No Realtime equivalent found | Unverified |
| `EXT-NO-EQUIVALENT`, `NET-CALL`, `CRON-JOB`, `VAULT-USE` | No `pg_cron`, `pg_net`, Vault or `pgsodium` equivalent found. Scheduled work is described as running outside the database (for example Lambda with a scheduler) | Documented (scheduling), Unverified (extensions) |
| `EXT-DEFAULT` | `pg_graphql` and `supabase_vault` (in older projects also `pgsodium`, `pgjwt`) are enabled in every Supabase project, so they appear in dumps whether or not the app uses them | From Supabase project defaults; check with `select extname from pg_extension` |
| `EXT-VERIFY` | Only some extensions (such as pgvector and PostGIS) are named; the full list was not found | Unverified |
| `POLICY-CLAIMS` | `auth.uid()` works in RLS policies; the shape of the token for `auth.jwt()`, `auth.role()`, `auth.email()` is not documented | Reported (uid), Unverified (others) |
| `RLS` | RLS policies were copied unchanged in the hands-on test | Reported |
| Reserved schemas | Migrations that create a schema named `amplify`, `auth`, `extensions`, `storage`, `realtime` (and a few more) fail; creating or altering objects inside `auth` fails. Tables may still reference `auth."user"(id)`. | Documented |

## Not covered by SQL analysis

Edge Functions, Storage objects, Auth configuration (providers, redirect URLs, templates, MFA), secrets, and `supabase-js` client code. A future `codemod` stage is planned for the client code (for example `auth.signInWithPassword` to the Amplify auth client).

## Hosted-service limits worth knowing

Documented limits that affect migrated workloads: the Data API times out after 3 s for `anon`, 8 s for `authenticated` and 120 s for `service_role` (60 s when deployed); backends sleep after 5 minutes idle; Basic-plan backends are paused after 7 days unused. Check current plan limits before moving a busy project.
