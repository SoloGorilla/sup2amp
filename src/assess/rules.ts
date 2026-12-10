/**
 * Rule catalogue for `sup2amp assess`.
 *
 * Every rule is a heuristic over SQL text. Facts about the target come from
 * the public AWS Amplify Gen 3 documentation (see docs/compatibility.md); where
 * a point could not be verified the rule says "review", never "supported".
 */

import { ID, NAME, QNAME, nameList, qualifiedName, splitTopLevel, unquote } from "../sql/ident.js";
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
    id: "AUTH-TRIGGER-FN",
    severity: "review",
    title: "Trigger function that looks like a sign-up hook on auth.users",
    advice:
      'The function returns trigger and reads raw_user_meta_data or raw_app_meta_data, so it is probably attached to auth.users. Dumps of only your own schema do not contain triggers on auth.users, and Amplify Gen 3 does not allow them on auth."user". Check with: select tgname, tgfoid::regproc from pg_trigger where tgrelid = \'auth.users\'::regclass and not tgisinternal;',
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
      "pg_cron and pg_net have no verified equivalent in Amplify Gen 3. Re-implement the feature outside the database (a scheduler, server code) or confirm availability.",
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
    id: "EXT-DEFAULT",
    severity: "info",
    title: "Extension that Supabase installs by default",
    advice:
      "Supabase enables this extension in every project, so its presence alone does not mean your app uses it. It only matters if you use the GraphQL endpoint (pg_graphql) or store secrets in Vault (supabase_vault, pgsodium); Vault use in SQL is reported separately as VAULT-USE.",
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
    title: "Table in public without an explicit grant to authenticated",
    advice:
      "An independent migration test found that Amplify Gen 3 needs an explicit grant on every table (for example grant select, insert, update, delete on public.<table> to authenticated); without it requests fail with permission denied. Add the grants to the migration. Only tables in the public schema are checked; tables in other schemas need grants only if your app reads them through the Data API.",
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

const NO_EQUIVALENT_EXTENSIONS: ReadonlySet<string> = new Set(["pg_cron", "pg_net"]);

/** Extensions Supabase enables in new projects; reported as info unless they are actually used. */
const SUPABASE_DEFAULT_EXTENSIONS: ReadonlySet<string> = new Set(["pg_graphql", "supabase_vault", "pgsodium", "pgjwt"]);

/** Extensions that need no attention at all. */
const IGNORED_EXTENSIONS: ReadonlySet<string> = new Set(["plpgsql", "pg_stat_statements"]);

/** Roles that exist in Amplify Gen 3 per its documentation (plus postgres and public). */
const KNOWN_ROLES: ReadonlySet<string> = new Set(["anon", "authenticated", "service_role", "postgres", "public"]);

export interface Target {
  /** Schema name without quotes. */
  schema: string;
  /** Object name without quotes. */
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
  return second ? { schema: unquote(first), name: unquote(second) } : { schema: "public", name: unquote(first) };
};

const schemaOnly = (m: RegExpExecArray): Target => ({ schema: unquote(m[1]!) });

const TARGET_PATTERNS: readonly TargetPattern[] = [
  { re: new RegExp(`^create schema (?:if not exists )?${NAME}`), pick: schemaOnly },
  { re: new RegExp(`^comment on schema ${NAME}`), pick: schemaOnly },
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
  { re: new RegExp(`^(?:grant|revoke) .+? on all (?:tables|sequences|functions) in schema ${NAME}`), pick: schemaOnly },
  { re: new RegExp(`^(?:grant|revoke) .+? on schema ${NAME}`), pick: schemaOnly },
  {
    re: new RegExp(`^(?:grant|revoke) .+? on (?:table |sequence |function |type |domain )?${QNAME}`),
    pick: (m) => qualified(m),
  },
  { re: new RegExp(`^alter default privileges .*?in schema ${NAME}`), pick: schemaOnly },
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

const EXTENSION_RE = new RegExp(`^create extension (?:if not exists )?${NAME}`);

/** Extension name (without quotes) of a CREATE EXTENSION statement. */
export function extensionOf(norm: string): string | undefined {
  const m = EXTENSION_RE.exec(norm);
  return m ? unquote(m[1]!) : undefined;
}

export interface Grant {
  /** Text between ON and TO, such as `table public.a, public.b`; undefined for role membership grants. */
  on?: string;
  /** Grantee roles, without quotes. */
  grantees: string[];
  /** True for ALTER DEFAULT PRIVILEGES ... GRANT. */
  isDefault: boolean;
  /** Schema of `alter default privileges ... in schema x`, without quotes. */
  defaultSchema?: string;
}

const DEFAULT_SCHEMA_RE = new RegExp(`\\bin schema ${NAME}`);

/** Parse a GRANT or ALTER DEFAULT PRIVILEGES ... GRANT statement. */
export function parseGrant(norm: string): Grant | undefined {
  let rest = norm;
  let isDefault = false;
  let defaultSchema: string | undefined;
  if (rest.startsWith("alter default privileges ")) {
    const at = rest.indexOf(" grant ");
    if (at === -1) return undefined;
    const schema = DEFAULT_SCHEMA_RE.exec(rest.slice(0, at))?.[1];
    if (schema !== undefined) defaultSchema = unquote(schema);
    rest = rest.slice(at + 1);
    isDefault = true;
  }
  if (!rest.startsWith("grant ")) return undefined;
  const toAt = rest.lastIndexOf(" to ");
  if (toAt === -1) return undefined;
  const head = rest.slice("grant ".length, toAt);
  const onAt = head.indexOf(" on ");
  const grantees = splitTopLevel(rest.slice(toAt + 4).replace(/ granted by .*$/, "").replace(/ with .*$/, ""))
    .map((r) => unquote(r.replace(/^group /, "")))
    .filter((r) => r.length > 0);
  const grant: Grant = { grantees, isDefault };
  if (onAt !== -1) grant.on = head.slice(onAt + 4).trim();
  if (defaultSchema !== undefined) grant.defaultSchema = defaultSchema;
  return grant;
}

const NOT_TABLES =
  /^(?:schema|sequence|function|procedure|routine|type|domain|database|tablespace|language|large object|foreign data wrapper|foreign server|parameter|all (?:sequences|functions|procedures|routines)) /;

/** Tables named in the ON part of a grant (qualified, without quotes); empty for other object kinds. */
export function grantedTables(on: string): string[] {
  if (NOT_TABLES.test(on) || on.startsWith("all tables ")) return [];
  return nameList(on.replace(/^table /, ""));
}

const OBJECT_RE = new RegExp(
  `^(?:create (?:or replace )?(?:unlogged )?table(?: if not exists)?|alter table(?: if exists)?(?: only)?) ${QNAME}`,
);

function tableName(norm: string): string | undefined {
  const m = OBJECT_RE.exec(norm);
  return m ? qualifiedName(m[1]!, m[2]) : undefined;
}

const TRIGGER_NAME_RE = new RegExp(`^create (?:or replace )?(?:constraint )?trigger ${NAME}`);
const TRIGGER_FUNCTION_RE = new RegExp(`\\bexecute (?:function|procedure) ${QNAME}`);

/** Function run by a `create trigger ... on auth.users` statement, qualified and without quotes. */
export function authTriggerFunction(norm: string): string | undefined {
  if (!/^create (?:or replace )?(?:constraint )?trigger /.test(norm) || !/\bon auth\.users?\b/.test(norm)) return undefined;
  const m = TRIGGER_FUNCTION_RE.exec(norm);
  return m ? qualifiedName(m[1]!, m[2]) : undefined;
}
const ROLE_RE = new RegExp(`^create (?:role|group|user(?! mapping\\b)) ${NAME}`);
const POLICY_TABLE_RE = new RegExp(`^create policy ${ID} on ${QNAME}`);
const REALTIME_ALTER_RE = /^alter publication supabase_realtime (?:add|set) (.+)$/;
const REALTIME_CREATE_RE = /^create publication supabase_realtime for (.+?)(?: with \(.*\))?$/;

/** Tables (or `schema.*`) listed in a publication's table list. */
function publicationObjects(list: string): string[] {
  if (/^all tables\b/.test(list)) return ["all tables"];
  const out: string[] = [];
  for (const part of splitTopLevel(list)) {
    const item = part.replace(/^table /, "");
    const inSchema = new RegExp(`^tables in schema ${NAME}`).exec(item);
    if (inSchema) {
      out.push(`${unquote(inSchema[1]!)}.*`);
      continue;
    }
    out.push(...nameList(item));
  }
  return out;
}

/** Evaluate one (non-boilerplate) statement against all rules. */
export function evaluate(stmt: Statement): Hit[] {
  const { norm, code, line } = stmt;
  const hits: Hit[] = [];
  const add = (ruleId: string, object?: string): void => {
    hits.push(object === undefined ? { ruleId, line } : { ruleId, line, object });
  };

  const isTriggerDdl = /^create (?:or replace )?(?:constraint )?trigger /.test(norm);
  const isPolicyDdl = /^create policy /.test(norm);
  const isData = /^(?:insert into|copy) /.test(norm);

  // --- auth ---------------------------------------------------------------
  if (isTriggerDdl && /\bon auth\.users?\b/.test(norm)) {
    const name = TRIGGER_NAME_RE.exec(norm)?.[1];
    add("AUTH-TRIGGER", name === undefined ? undefined : unquote(name));
  } else if (/\breferences auth\.users?\b/.test(norm)) {
    add("AUTH-FK", tableName(norm));
  } else if (/\bauth\.users?\b/.test(code) && !isData) {
    add("AUTH-REF");
  }
  if (
    /^create (?:or replace )?function /.test(norm) &&
    /\breturns trigger\b/.test(norm) &&
    /\braw_(?:user|app)_meta_data\b/.test(code)
  ) {
    const fn = targetOf(norm);
    add("AUTH-TRIGGER-FN", fn?.name === undefined ? undefined : `${fn.schema}.${fn.name}`);
  }
  const authData = /^(?:insert into|copy) auth\.(users|identities)\b/.exec(norm);
  if (authData) add("AUTH-DATA", `auth.${authData[1]}`);

  // --- roles --------------------------------------------------------------
  const role = ROLE_RE.exec(norm)?.[1];
  if (role !== undefined) add("ROLE-DDL", unquote(role));

  // --- extensions ---------------------------------------------------------
  const ext = extensionOf(norm);
  if (ext && !IGNORED_EXTENSIONS.has(ext)) {
    const ruleId = NO_EQUIVALENT_EXTENSIONS.has(ext)
      ? "EXT-NO-EQUIVALENT"
      : SUPABASE_DEFAULT_EXTENSIONS.has(ext)
        ? "EXT-DEFAULT"
        : "EXT-VERIFY";
    add(ruleId, ext);
  }

  // --- features that depend on Supabase services --------------------------
  if (/\bstorage\.(?:buckets|objects|foldername|filename|extension|search)\b/.test(code)) {
    add("STORAGE", isPolicyDdl ? "storage policy" : undefined);
  }
  const realtimeList = REALTIME_ALTER_RE.exec(norm)?.[1] ?? REALTIME_CREATE_RE.exec(norm)?.[1];
  const realtimeObjects = realtimeList === undefined ? [] : publicationObjects(realtimeList);
  for (const object of realtimeObjects) add("REALTIME", object);
  if (realtimeObjects.length === 0 && /\brealtime\.(?:subscription|messages|broadcast_changes|send|topic)\b/.test(code)) {
    add("REALTIME");
  }
  if (/\bnet\.http_[a-z_]+\b/.test(code) || /\bsupabase_functions\.http_request\b/.test(code)) add("NET-CALL");
  if (/\bcron\.(?:schedule|schedule_in_database|unschedule|alter_job)\b/.test(code)) add("CRON-JOB");
  if (/\bvault\.(?:secrets|decrypted_secrets|create_secret|update_secret)\b/.test(code) || /\bpgsodium\.[a-z_]+/.test(code)) {
    add("VAULT-USE");
  }

  // --- RLS ----------------------------------------------------------------
  if (/\b(?:enable|force) row level security\b/.test(norm)) {
    add("RLS", tableName(norm));
  }
  if (isPolicyDdl) {
    const m = POLICY_TABLE_RE.exec(norm);
    const table = m ? qualifiedName(m[1]!, m[2]) : undefined;
    add("RLS", table);
    // Claims are usually read as current_setting('request.jwt.claims'), i.e. inside a string.
    if (/\bauth\.(?:jwt|role|email)\(\)/.test(code) || /request\.jwt\.claims?\b/i.test(stmt.text)) {
      add("POLICY-CLAIMS", table);
    }
  }

  // --- grants -------------------------------------------------------------
  const grant = parseGrant(norm);
  if (grant) {
    for (const grantee of grant.grantees) {
      if (!KNOWN_ROLES.has(grantee)) add("GRANT-ROLE", grantee);
    }
  }

  return hits;
}
