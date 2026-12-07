# Contributing

Thanks for helping. sup2amp is early, so small, well-tested changes are easiest to review.

## Setup

```bash
npm ci
npm run typecheck
npm test
npm run build
npm run dev -- assess test/fixtures/sample-dump.sql
```

Node.js 22 or newer is required.

## Ground rules

- **Synthetic data only.** Fixtures, tests, issues and pull requests must never contain real emails, ids, keys, connection strings or dumps from a real project. If you need a sample, invent one.
- **Keep the tool local and read-only by default.** No telemetry, no network calls in `assess`, no writing credentials to disk.
- **Reports never echo statement text or row data**, only object names and line numbers.
- **Say what is verified.** If a rule depends on a claim about Amplify Gen 3, link the source in `docs/compatibility.md`. If you could not verify it, make the rule `review`, not `blocker`.
- **No branding.** Do not add Supabase, AWS or Amplify logos or colours, and do not word anything so that it looks official.

## Adding or changing an `assess` rule

1. Add the rule definition (id, severity, title, advice) to `src/assess/rules.ts` and the detection to `evaluate()` (or a post-pass in `src/assess/assess.ts` when it needs context across statements).
2. Add the smallest SQL that triggers it to `test/fixtures/sample-dump.sql`, or write a focused inline test.
3. Cover the false-positive case too: one test that shows the rule staying quiet.
4. Add a row to the rule table in `README.md` (a test checks that every rule id is documented) and the supporting facts to `docs/compatibility.md`.

## Pull requests

- One topic per pull request, with tests.
- `npm run typecheck && npm test && npm run build` must pass.
- Explain the user-visible effect in the description.

By contributing you agree that your contribution is licensed under the Apache License 2.0.
