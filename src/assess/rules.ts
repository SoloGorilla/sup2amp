/**
 * Rule catalogue for `sup2amp assess`.
 *
 * Every rule is a heuristic over SQL text. Facts about the target come from
 * the public AWS Amplify Gen 3 documentation (see docs/compatibility.md); where
 * a point could not be verified the rule says "review", never "supported".
 */

import type { Statement } from "../sql/split.js";

export type Severity = "blocker" | "manual" | "review" | "info";

export const SEVERITY_ORDER: readonly Severity[] = ["blocker", "manual", "review", "info"];

export interface RuleDef {
  id: string;
  severity: Severity;
  title: string;
  advice: string;
}

export interface Hit {
  ruleId: string;
  line: number;
  /** Name of the affected object (table, extension, role…). Never statement text or data. */
  object?: string;
}

const RULE_LIST: readonly RuleDef[] = [
  {
    id: "AUTH-TRIGGER",
    severity: "blocker",
    title: "Trigger on auth.users",
    advice:
      'Amplify Gen 3 does not allow triggers on auth."user". Move the logic (for example creating a profile row after sign-up) into application code or a server-side call.',
  },
  {
    id: "ROLE-DDL",
    severity: "blocker",
    title: "CREATE ROLE / USER / GROUP",
    advice:
      "Creating database roles is not allowed. Use the built-in anon, authenticated and service_role roles and express access with grants and RLS policies.",
  },
  {
    id: "AUTH-FK",
    severity: "manual",
    title: "Foreign key to auth.users",
    advice:
      'Amplify Gen 3 keeps users in auth."user" (singular) with text ids, while Supabase uses auth.users with uuid ids. Point the reference at auth."user"(id), change the referencing column type to text, and remap the stored ids (planned: `sup2amp users` / `sup2amp data`).',
  },
  {
    id: "AUTH-REF",
    severity: "manual",
    title: "Other reference to auth.users",
    advice:
      'Views, functions or policies that read auth.users need to be rewritten against auth."user" (singular, text ids); check column names too.',
  },
  {
    id: "AUTH-DATA",
    severity: "manual",
    title: "User rows in the dump",
    advice:
      "Users can only be created through the Amplify CLI or the server-admin API, and password hashes cannot be migrated. Create users without passwords, map old ids to new ones, and let users reset their password.",
  },
  {
    id: "STORAGE",
    severity: "manual",
    title: "Supabase Storage (storage.buckets / storage.objects)",
    advice:
      "No verified one-to-one equivalent. Files would move to S3 and the access rules (storage policies) need to be re-implemented in application or server logic.",
  },
  {
    id: "REALTIME",
    severity: "manual",
    title: "Supabase Realtime",
    advice:
      "No verified equivalent in Amplify Gen 3. Tables added to the supabase_realtime publication or code using realtime.* need another mechanism (polling or a separate service).",
  },
  {
    id: "EXT-NO-EQUIVALENT",
    severity: "manual",
    title: "Extension without a verified equivalent",
    advice:
      "pg_cron, pg_net, Vault/pgsodium and pg_graphql have no verified equivalent in Amplify Gen 3. Re-implement the feature outside the database (scheduler, server code, secrets manager) or confirm availability.",
  },
  {
    id: "NET-CALL",
    severity: "manual",
    title: "HTTP call from the database (pg_net / supabase_functions)",
    advice:
      "Outbound HTTP from SQL (net.http_*) depends on pg_net, which has no verified equivalent. Move the call into server code that reacts to the change.",
  },
  {
    id: "CRON-JOB",
    severity: "manual",
    title: "Scheduled job (pg_cron)",
    advice: "cron.schedule(...) jobs have no verified equivalent. Re-create them with an external scheduler or server-side scheduled logic.",
  },
  {
    id: "VAULT-USE",
    severity: "manual",
    title: "Vault / pgsodium usage",
    advice: "Secrets stored with Vault or pgsodium need to move to another secret store; they do not migrate with the schema.",
  },
  {
    id: "EXT-VERIFY",
    severity: "review",
    title: "Extension availability not verified",
    advice:
      "Check that the extension is offered by Amplify Gen 3 before migrating. Only a few (such as pgvector and PostGIS) are named in the documentation; everything else is unverified.",
  },
  {
    id: "POLICY-CLAIMS",
    severity: "review",
    title: "RLS policy reads JWT claims directly",
    advice:
      "auth.uid() is documented to work in policies. auth.jwt(), auth.role(), auth.email() and request.jwt.claim.* depend on the shape of the Amplify token; test each policy.",
  },
  {
    id: "GRANT-MISSING",
    severity: "manual",
    title: "Table without an explicit grant to authenticated",
    advice:
      "An independent migration test found that Amplify Gen 3 needs an explicit grant on every table (for example grant select, insert, update, delete on public.<table> to authenticated); without it requests fail with permission denied. Add the grants to the migration.",
  },
  {
    id: "GRANT-ROLE",
    severity: "review",
    title: "Grant to a Supabase-internal role",
    advice:
      "Only anon, authenticated and service_role are documented. Grants to other Supabase roles (supabase_admin, authenticator, …) will probably fail or be meaningless; remove or replace them.",
  },
  {
    id: "RLS",
    severity: "info",
    title: "Row level security",
    advice:
      "RLS statements and policies are expected to carry over. If user id columns change from uuid to text, make sure policy comparisons such as user_id = auth.uid() still type-check.",
  },
];

export const RULES: ReadonlyMap<string, RuleDef> = new Map(RULE_LIST.map((r) => [r.id, r]));

export function ruleDef(id: string): RuleDef {
  const def = RULES.get(id);
  if (!def) throw new Error(`Unknown rule id: ${id}`);
  return def;
}

/** Schemas created and owned by Supabase. DDL inside them is boilerplate in a full dump. */
export const MANAGED_SCHEMAS: ReadonlySet<string> = new Set([
  "auth",
  "storage",
  "realtime",
  "_realtime",
  "extensions",
  "graphql",
  "graphql_public",
  "vault",
  "pgsodium",
  "pgsodium_masks",
  "supabase_functions",
  "supabase_migrations",
  "net",
  "cron",
  "pgbouncer",
]);

const NO_EQUIVALENT_EXTENSIONS: ReadonlySet<string> = new Set([
  "pg_cron",
  "pg_net",
  "supabase_vault",
  "vault",
  "pgsodium",
  "pg_graphql",
]);

/** Extensions that need no attention at all. */
const IGNORED_EXTENSIONS: ReadonlySet<string> = new Set(["plpgsql", "pg_stat_statements"]);

/** Roles that exist in Amplify Gen 3 per its documentation (plus postgres and public). */
const KNOWN_ROLES: ReadonlySet<string> = new Set(["anon", "authenticated", "service_role", "postgres", "public"]);

const NAME = "([a-z_][a-z0-9_$-]*)";
const QNAME = `${NAME}(?:\\.${NAME})?`;

export interface Target {
  schema: string;
  name?: string;
}

interface TargetPattern {
  re: RegExp;
  pick: (m: RegExpExecArray) => Target | undefined;
}

const qualified = (m: RegExpExecArray, a = 1): Target | undefined => {
  const first = m[a];
  if (!first) return undefined;
  const second = m[a + 1];
  return second ? { schema: first, name: second } : { schema: "public", name: first };
};

const TARGET_PATTERNS: readonly TargetPattern[] = [
  { re: new RegExp(`^create schema (?:if not exists )?${NAME}`), pick: (m) => ({ schema: m[1]! }) },
  { re: new RegExp(`^comment on schema ${NAME}`), pick: (m) => ({ schema: m[1]! }) },
  {
    re: new RegExp(
      `^(?:create (?:or replace )?(?:unlogged |temp(?:orary)? |recursive |materialized )?(?:table|view|function|procedure|type|sequence|domain|aggregate)|alter (?:table|view|materialized view|function|procedure|type|sequence|domain)|drop (?:table|view|materialized view|function|procedure|type|sequence|domain))(?: if (?:not )?exists)?(?: only)? ${QNAME}`,
    ),
    pick: (m) => qualified(m),
  },
  {
    re: new RegExp(`^comment on (?:table|column|function|type|view|sequence|materialized view) ${QNAME}`),
    pick: (m) => qualified(m),
  },
  {
    re: new RegExp(`^create (?:unique )?index(?: concurrently)?(?: if not exists)?(?: ${NAME})? on(?: only)? ${QNAME}`),
    pick: (m) => qualified(m, 2),
  },
  { re: new RegExp(`^(?:grant|revoke) .+? on all (?:tables|sequences|functions) in schema ${NAME}`), pick: (m) => ({ schema: m[1]! }) },
  { re: new RegExp(`^(?:grant|revoke) .+? on schema ${NAME}`), pick: (m) => ({ schema: m[1]! }) },
  {
    re: new RegExp(`^(?:grant|revoke) .+? on (?:table |sequence |function |type |domain )?${QNAME}`),
    pick: (m) => qualified(m),
  },
  { re: new RegExp(`^alter default privileges .*?in schema ${NAME}`), pick: (m) => ({ schema: m[1]! }) },
];

/** Schema (and object) that a DDL statement is about, or undefined when it can't be told. */
export function targetOf(norm: string): Target | undefined {
  for (const { re, pick } of TARGET_PATTERNS) {
    const m = re.exec(norm);
    if (m) return pick(m);
  }
  return undefined;
}

/** True for boilerplate DDL inside a Supabase-managed schema; such statements are counted, not judged. */
export function isManagedBoilerplate(norm: string): boolean {
  if (/^(?:insert into|copy|update|delete from) /.test(norm)) return false;
  if (/^create (?:or replace )?(?:constraint )?trigger /.test(norm)) return false;
  if (/^create policy /.test(norm)) return false;
  const t = targetOf(norm);
  return t !== undefined && MANAGED_SCHEMAS.has(t.schema);
}

const OBJECT_RE = /^(?:create (?:or replace )?(?:unlogged )?table(?: if not exists)?|alter table(?: if exists)?(?: only)?) ([a-z_][a-z0-9_$.-]*)/;

function tableName(norm: string): string | undefined {
  return OBJECT_RE.exec(norm)?.[1];
}

/** Evaluate one (non-boilerplate) statement against all rules. */
export function evaluate(stmt: Statement): Hit[] {
  const { norm, line } = stmt;
  const low = stmt.text.toLowerCase().replace(/\s+/g, " ").replace(/"/g, "");
  const hits: Hit[] = [];
  const add = (ruleId: string, object?: string): void => {
    hits.push(object === undefined ? { ruleId, line } : { ruleId, line, object });
  };

  const isTriggerDdl = /^create (?:or replace )?(?:constraint )?trigger /.test(norm);
  const isPolicyDdl = /^create policy /.test(norm);

  // --- auth ---------------------------------------------------------------
  if (isTriggerDdl && /\bon auth\.users?\b/.test(norm)) {
    add("AUTH-TRIGGER", /^create (?:or replace )?(?:constraint )?trigger ([a-z_][a-z0-9_$-]*)/.exec(norm)?.[1]);
  } else if (/\breferences auth\.users?\b/.test(norm)) {
    add("AUTH-FK", tableName(norm));
  } else if (/\bauth\.users?\b/.test(low) && !/^(?:insert into|copy) /.test(norm)) {
    add("AUTH-REF");
  }
  if (/^(?:insert into|copy) auth\.(?:users|identities)\b/.test(norm)) {
    add("AUTH-DATA", /^(?:insert into|copy) (auth\.[a-z_]+)/.exec(norm)?.[1]);
  }

  // --- roles --------------------------------------------------------------
  if (/^create (?:role|user|group) /.test(norm)) {
    add("ROLE-DDL", /^create (?:role|user|group) ([a-z_][a-z0-9_$-]*)/.exec(norm)?.[1]);
  }

  // --- extensions ---------------------------------------------------------
  const ext = /^create extension (?:if not exists )?([a-z0-9_$-]+)/.exec(norm)?.[1];
  if (ext && !IGNORED_EXTENSIONS.has(ext)) {
    add(NO_EQUIVALENT_EXTENSIONS.has(ext) ? "EXT-NO-EQUIVALENT" : "EXT-VERIFY", ext);
  }

  // --- features that depend on Supabase services --------------------------
  if (/\bstorage\.(?:buckets|objects|foldername|filename|extension|search)\b/.test(low)) {
    add("STORAGE", isPolicyDdl ? "storage policy" : undefined);
  }
  const realtimeTable = /^alter publication supabase_realtime (?:add|set|drop) table (?:only )?([a-z_][a-z0-9_$.-]*)/.exec(norm)?.[1];
  if (realtimeTable || /\brealtime\.(?:subscription|messages|broadcast_changes|send|topic)\b/.test(low)) {
    add("REALTIME", realtimeTable);
  }
  if (/\bnet\.http_[a-z_]+\b/.test(low) || /\bsupabase_functions\.http_request\b/.test(low)) add("NET-CALL");
  if (/\bcron\.(?:schedule|schedule_in_database|unschedule|alter_job)\b/.test(low)) add("CRON-JOB");
  if (/\bvault\.(?:secrets|decrypted_secrets|create_secret|update_secret)\b/.test(low) || /\bpgsodium\.[a-z_]+/.test(low)) {
    add("VAULT-USE");
  }

  // --- RLS ----------------------------------------------------------------
  if (/\benable row level security\b/.test(norm) || /\bforce row level security\b/.test(norm)) {
    add("RLS", tableName(norm));
  }
  if (isPolicyDdl) {
    add("RLS", /^create policy .+? on ([a-z_][a-z0-9_$.-]*)/.exec(norm)?.[1]);
    if (/\bauth\.(?:jwt|role|email)\(\)/.test(low) || /request\.jwt\.claims?/.test(low)) {
      add("POLICY-CLAIMS", /^create policy .+? on ([a-z_][a-z0-9_$.-]*)/.exec(norm)?.[1]);
    }
  }

  // --- grants -------------------------------------------------------------
  if (/^(?:grant|alter default privileges) /.test(norm)) {
    const toIndex = norm.lastIndexOf(" to ");
    if (toIndex !== -1) {
      const roles = norm
        .slice(toIndex + 4)
        .replace(/\bwith grant option\b/g, "")
        .split(",")
        .map((r) => r.trim().replace(/^group /, ""))
        .filter((r) => r.length > 0);
      for (const role of roles) {
        if (!KNOWN_ROLES.has(role)) add("GRANT-ROLE", role);
      }
    }
  }

  return hits;
}
