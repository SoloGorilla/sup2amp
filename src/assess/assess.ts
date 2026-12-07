import { splitStatements } from "../sql/split.js";
import { VERSION } from "../version.js";
import { MANAGED_SCHEMAS, SEVERITY_ORDER, evaluate, isManagedBoilerplate, ruleDef, targetOf } from "./rules.js";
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
  inserts: number;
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

const GRANT_TABLE_RE = /^grant .+? on (?:table )?([a-z_][a-z0-9_$-]*(?:\.[a-z_][a-z0-9_$-]*)?) to /;

/** Remember tables (or whole schemas) that are granted to `authenticated`. */
function recordGrant(norm: string, tables: Set<string>, schemas: Set<string>): void {
  const isGrant = norm.startsWith("grant ");
  const isDefault = norm.startsWith("alter default privileges ") && /\bgrant\b/.test(norm);
  if (!isGrant && !isDefault) return;
  const toIndex = norm.lastIndexOf(" to ");
  if (toIndex === -1) return;
  const roles = norm
    .slice(toIndex + 4)
    .split(",")
    .map((r) => r.replace(/\bwith grant option\b/g, "").trim());
  if (!roles.includes("authenticated")) return;

  const allIn = /\bon all tables in schema ([a-z_][a-z0-9_$-]*)/.exec(norm)?.[1];
  if (isGrant && allIn) {
    schemas.add(allIn);
    return;
  }
  if (isDefault) {
    const schema = /\bin schema ([a-z_][a-z0-9_$-]*)/.exec(norm)?.[1];
    if (schema && /\bon tables\b/.test(norm)) schemas.add(schema);
    return;
  }
  const m = GRANT_TABLE_RE.exec(norm);
  if (m && !/ on (?:schema|sequence|function|type|domain|all) /.test(norm)) {
    const name = m[1]!;
    tables.add(name.includes(".") ? name : `public.${name}`);
  }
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
    inserts: 0,
  };
  const extensions = new Set<string>();
  const hits: Hit[] = [];
  const createdTables: Array<{ key: string; line: number }> = [];
  const grantedTables = new Set<string>();
  const grantedSchemas = new Set<string>();

  for (const stmt of statements) {
    const { norm } = stmt;

    if (/^copy .+ from stdin\b/.test(norm)) inventory.copyBlocks++;
    if (/^insert into /.test(norm)) inventory.inserts++;

    if (isManagedBoilerplate(norm)) {
      inventory.managedBoilerplate++;
      continue;
    }

    const target = targetOf(norm);
    const userSchema = target === undefined || !MANAGED_SCHEMAS.has(target.schema);
    if (userSchema) {
      if (/^create (?:unlogged |temp(?:orary)? )?table\b/.test(norm)) {
        inventory.tables++;
        if (target?.name) createdTables.push({ key: `${target.schema}.${target.name}`, line: stmt.line });
      }
      else if (/^create (?:or replace )?(?:materialized )?view\b/.test(norm)) inventory.views++;
      else if (/^create (?:or replace )?(?:function|procedure)\b/.test(norm)) inventory.functions++;
    }
    if (/^create (?:or replace )?(?:constraint )?trigger\b/.test(norm)) inventory.triggers++;
    if (/^create policy\b/.test(norm)) inventory.policies++;
    if (/\benable row level security\b/.test(norm)) inventory.rlsTables++;
    const ext = /^create extension (?:if not exists )?([a-z0-9_$-]+)/.exec(norm)?.[1];
    if (ext) extensions.add(ext);

    recordGrant(norm, grantedTables, grantedSchemas);
    hits.push(...evaluate(stmt));
  }
  for (const t of createdTables) {
    const schema = t.key.slice(0, t.key.indexOf("."));
    if (!grantedTables.has(t.key) && !grantedSchemas.has(schema)) {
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
