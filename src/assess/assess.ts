import { splitStatements } from "../sql/split.js";
import { VERSION } from "../version.js";
import {
  MANAGED_SCHEMAS,
  SEVERITY_ORDER,
  authTriggerFunction,
  evaluate,
  extensionOf,
  grantedTables,
  isManagedBoilerplate,
  parseGrant,
  ruleDef,
  targetOf,
} from "./rules.js";
import { splitTopLevel, unquote } from "../sql/ident.js";
import type { Hit, RuleDef, Severity } from "./rules.js";

export interface Inventory {
  statements: number;
  /** DDL inside Supabase-managed schemas (auth, storage, …) that was counted but not judged. */
  managedBoilerplate: number;
  tables: number;
  views: number;
  functions: number;
  triggers: number;
  policies: number;
  rlsTables: number;
  extensions: string[];
  /** `COPY … FROM stdin` blocks, i.e. the dump carries table data. */
  copyBlocks: number;
  /** Data rows in all COPY blocks. */
  copyRows: number;
  inserts: number;
  /** Rows for auth.users in the dump (COPY rows plus INSERT value lists). Count only, never the data. */
  authUserRows: number;
}

export interface RuleSummary {
  rule: RuleDef;
  count: number;
  /** First lines on which the rule fired (capped). */
  lines: number[];
  /** Distinct affected object names (capped). */
  objects: string[];
}

export interface AssessResult {
  tool: "sup2amp";
  version: string;
  source: string;
  inventory: Inventory;
  findings: RuleSummary[];
  /** Number of hits per severity. */
  counts: Record<Severity, number>;
}

const MAX_LINES = 10;
const MAX_OBJECTS = 25;

function emptyCounts(): Record<Severity, number> {
  return { blocker: 0, manual: 0, review: 0, info: 0 };
}

/** Wildcard used when default privileges apply to every schema. */
const ALL_SCHEMAS = "*";

/** Remember tables (or whole schemas) that are granted to `authenticated`. */
function recordGrant(norm: string, tables: Set<string>, schemas: Set<string>): void {
  const grant = parseGrant(norm);
  if (!grant || grant.on === undefined || !grant.grantees.includes("authenticated")) return;
  if (grant.isDefault) {
    if (/^tables\b/.test(grant.on)) schemas.add(grant.defaultSchema ?? ALL_SCHEMAS);
    return;
  }
  const allIn = /^all tables in schema (.+)$/.exec(grant.on)?.[1];
  if (allIn !== undefined) {
    for (const schema of splitTopLevel(allIn)) schemas.add(unquote(schema));
    return;
  }
  for (const table of grantedTables(grant.on)) tables.add(table);
}

/** Number of rows in an INSERT ... VALUES list (approximate: counts `), (` between tuples). */
function insertRows(norm: string): number {
  const at = norm.indexOf(" values ");
  if (at === -1) return 0;
  return 1 + (norm.slice(at).match(/\) ?, ?\(/g)?.length ?? 0);
}

export function assessSql(sql: string, source = "<input>"): AssessResult {
  const statements = splitStatements(sql);
  const inventory: Inventory = {
    statements: statements.length,
    managedBoilerplate: 0,
    tables: 0,
    views: 0,
    functions: 0,
    triggers: 0,
    policies: 0,
    rlsTables: 0,
    extensions: [],
    copyBlocks: 0,
    copyRows: 0,
    inserts: 0,
    authUserRows: 0,
  };
  const extensions = new Set<string>();
  const hits: Hit[] = [];
  const createdTables: Array<{ key: string; line: number }> = [];
  const tablesGranted = new Set<string>();
  const schemasGranted = new Set<string>();
  const authTriggerFunctions = new Set<string>();

  for (const stmt of statements) {
    const { norm } = stmt;

    const isAuthUsers = /^(?:copy|insert into) auth\.users\b/.test(norm);
    if (/^copy .+ from stdin\b/.test(norm)) {
      inventory.copyBlocks++;
      inventory.copyRows += stmt.rows ?? 0;
      if (isAuthUsers) inventory.authUserRows += stmt.rows ?? 0;
    }
    if (/^insert into /.test(norm)) {
      inventory.inserts++;
      if (isAuthUsers) inventory.authUserRows += insertRows(norm);
    }

    if (isManagedBoilerplate(norm)) {
      inventory.managedBoilerplate++;
      continue;
    }

    const target = targetOf(norm);
    const userSchema = target === undefined || !MANAGED_SCHEMAS.has(target.schema);
    if (userSchema) {
      if (/^create (?:unlogged |temp(?:orary)? )?table\b/.test(norm)) {
        inventory.tables++;
        // Only public is checked: it is the schema apps normally read through the Data API.
        if (target?.name && target.schema === "public") {
          createdTables.push({ key: `${target.schema}.${target.name}`, line: stmt.line });
        }
      }
      else if (/^create (?:or replace )?(?:materialized )?view\b/.test(norm)) inventory.views++;
      else if (/^create (?:or replace )?(?:function|procedure)\b/.test(norm)) inventory.functions++;
    }
    if (/^create (?:or replace )?(?:constraint )?trigger\b/.test(norm)) inventory.triggers++;
    if (/^create policy\b/.test(norm)) inventory.policies++;
    if (/\benable row level security\b/.test(norm)) inventory.rlsTables++;
    const ext = extensionOf(norm);
    if (ext) extensions.add(ext);

    recordGrant(norm, tablesGranted, schemasGranted);
    const triggerFunction = authTriggerFunction(norm);
    if (triggerFunction !== undefined) authTriggerFunctions.add(triggerFunction);
    hits.push(...evaluate(stmt));
  }
  // A function already reported through its trigger on auth.users (AUTH-TRIGGER) needs no second, weaker finding.
  const reported = hits.filter(
    (h) => !(h.ruleId === "AUTH-TRIGGER-FN" && h.object !== undefined && authTriggerFunctions.has(h.object)),
  );
  hits.length = 0;
  hits.push(...reported);
  for (const t of createdTables) {
    const schema = t.key.slice(0, t.key.indexOf("."));
    if (!tablesGranted.has(t.key) && !schemasGranted.has(schema) && !schemasGranted.has(ALL_SCHEMAS)) {
      hits.push({ ruleId: "GRANT-MISSING", line: t.line, object: t.key });
    }
  }
  inventory.extensions = [...extensions].sort();

  const byRule = new Map<string, { lines: Set<number>; objects: Set<string>; count: number }>();
  const counts = emptyCounts();
  for (const hit of hits) {
    let entry = byRule.get(hit.ruleId);
    if (!entry) {
      entry = { lines: new Set(), objects: new Set(), count: 0 };
      byRule.set(hit.ruleId, entry);
    }
    entry.count++;
    if (entry.lines.size < MAX_LINES) entry.lines.add(hit.line);
    if (hit.object !== undefined && entry.objects.size < MAX_OBJECTS) entry.objects.add(hit.object);
    counts[ruleDef(hit.ruleId).severity]++;
  }

  const findings: RuleSummary[] = [...byRule.entries()]
    .map(([id, e]) => ({
      rule: ruleDef(id),
      count: e.count,
      lines: [...e.lines].sort((a, b) => a - b),
      objects: [...e.objects].sort(),
    }))
    .sort((a, b) => {
      const sev = SEVERITY_ORDER.indexOf(a.rule.severity) - SEVERITY_ORDER.indexOf(b.rule.severity);
      return sev !== 0 ? sev : a.rule.id.localeCompare(b.rule.id);
    });

  return { tool: "sup2amp", version: VERSION, source, inventory, findings, counts };
}

/** True if any finding is at least as severe as `threshold`. */
export function hasFindingsAtOrAbove(result: AssessResult, threshold: Severity): boolean {
  const limit = SEVERITY_ORDER.indexOf(threshold);
  return result.findings.some((f) => SEVERITY_ORDER.indexOf(f.rule.severity) <= limit);
}
