# sup2amp

Assess and (eventually) migrate Supabase projects to **AWS Amplify Gen 3**.

> **Status: early development.** Only `sup2amp assess` works today. The other commands are placeholders. Do not point any of this at a production database yet.

> sup2amp is an independent open-source project. It is **not affiliated with, endorsed by or sponsored by Supabase or Amazon Web Services**. "Supabase", "AWS" and "Amplify" are trademarks of their respective owners and are used here only to describe what the tool works with.

## Why

Amplify Gen 3 (announced at re:Invent 2026) bundles hosting, PostgreSQL, managed auth and a PostgREST-compatible Data API. It looks close to Supabase, but it is not a drop-in replacement: users live in a different table with different id types, passwords cannot be moved, triggers on the user table are not allowed, and Storage, Edge Functions, Realtime and `pg_cron` have no verified one-to-one equivalent. Before deciding to move, you want to know exactly what would break. That is what `assess` answers.

## Quick start

Requires Node.js 22 or newer. Not published to npm yet, so build from source:

```bash
git clone https://github.com/SoloGorilla/sup2amp.git
cd sup2amp
npm ci
npm run build

# Dump only your own schema (this keeps the report free of Supabase boilerplate):
supabase db dump --schema public -f schema.sql      # or: pg_dump --schema-only --schema=public --no-owner ...

node dist/cli.js assess schema.sql                  # Markdown report on stdout
node dist/cli.js assess schema.sql -f json -o report.json
node dist/cli.js assess schema.sql --fail-on blocker   # exit code 2 when a blocker exists (for CI)
cat schema.sql | node dist/cli.js assess -          # read from stdin
```

A dump of only `public` does not contain triggers on `auth.users`, the most common blocker. `assess` flags trigger functions that look like sign-up hooks (`AUTH-TRIGGER-FN`), but the reliable check is to run this in the SQL editor of the source project:

```sql
select tgname, tgfoid::regproc from pg_trigger where tgrelid = 'auth.users'::regclass and not tgisinternal;
```

During development you can skip the build: `npm run dev -- assess schema.sql`.

## What `assess` looks at

`assess` reads a SQL dump as text. It never connects to a database and never sends anything over the network. Findings are grouped by severity:

| Severity | Meaning |
| --- | --- |
| `blocker` | will not work as written |
| `manual` | needs a migration step or a rewrite |
| `review` | unverified, check before migrating |
| `info` | expected to carry over |

| Rule | Severity | What it catches |
| --- | --- | --- |
| `AUTH-TRIGGER` | blocker | trigger on `auth.users` |
| `ROLE-DDL` | blocker | `CREATE ROLE` / `USER` / `GROUP` |
| `AUTH-FK` | manual | foreign key to `auth.users` (uuid vs text ids, table name) |
| `AUTH-REF` | manual | views, functions, policies that read `auth.users` |
| `AUTH-DATA` | manual | user rows in the dump (passwords cannot be migrated) |
| `GRANT-MISSING` | manual | table in `public` with no grant to `authenticated` |
| `STORAGE` | manual | `storage.buckets` / `storage.objects` and storage policies |
| `REALTIME` | manual | `supabase_realtime` publication, `realtime.*` |
| `EXT-NO-EQUIVALENT` | manual | `pg_cron`, `pg_net` |
| `NET-CALL` | manual | `net.http_*` calls inside functions |
| `CRON-JOB` | manual | `cron.schedule(...)` |
| `VAULT-USE` | manual | `vault.*` / `pgsodium.*` usage |
| `AUTH-TRIGGER-FN` | review | trigger function reading `raw_user_meta_data` (probably a sign-up hook on `auth.users`) |
| `EXT-VERIFY` | review | any other extension (availability not verified) |
| `POLICY-CLAIMS` | review | policies reading `auth.jwt()`, `auth.role()`, `auth.email()` |
| `GRANT-ROLE` | review | grants to Supabase-internal roles |
| `EXT-DEFAULT` | info | `pg_graphql`, `supabase_vault`, `pgsodium`, `pgjwt`: enabled by Supabase by default |
| `RLS` | info | RLS and policies (expected to carry over) |

The report also lists what SQL cannot tell you: Edge Functions, Storage objects, Auth configuration, secrets and client code. See [docs/compatibility.md](docs/compatibility.md) for the facts behind each rule and which of them are verified.

Reports contain object names, counts and line numbers only. They never include statement text or row data. Names inside string literals and comments are ignored, and quoted names keep their case (`"User"` and `user` are different tables, as in PostgreSQL).

## Principles

- **Local only.** No telemetry, no network calls, no accounts.
- **Read-only by default.** Every command that could change something will be a dry run unless you opt in.
- **No credential storage.** Connection strings are read from the environment or a prompt, never written to disk.
- **Your data stays on your machine.** Id mappings and other files that may contain personal data are git-ignored by default.
- **Idempotent steps.** Re-running a stage should be safe.

## Roadmap

| Stage | Command | Status |
| --- | --- | --- |
| Assess a SQL dump | `assess` | working (heuristic) |
| Convert and apply the schema | `schema` | planned |
| Create users without passwords, map old ids to new ids | `users` | planned |
| Copy data, remapping user ids | `data` | planned |
| Rewrite `supabase-js` auth calls | `codemod` | planned |
| Storage → S3 and Edge Functions → server code scaffolds | `storage`, `functions` | planned |
| Compare source and target | `verify` | planned |

## Limitations

- `assess` is a text heuristic. It can miss things (dynamic SQL, objects created by tools it does not recognise) and can flag things that turn out fine. Treat it as a checklist, not a verdict.
- Facts about Amplify Gen 3 come from its public documentation and independent write-ups as of December 2026 and may change. Items we could not verify are labelled `review`, never "supported".
- Not legal, financial or architectural advice.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Please read [SECURITY.md](SECURITY.md) before reporting anything that involves credentials or personal data.

## License

[Apache-2.0](LICENSE)
