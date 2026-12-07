import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { assessSql, hasFindingsAtOrAbove } from "../src/assess/assess.js";
import { renderJson, renderMarkdown } from "../src/assess/report.js";

const fixture = readFileSync(new URL("./fixtures/sample-dump.sql", import.meta.url), "utf8");
const result = assessSql(fixture, "sample-dump.sql");
const byId = new Map(result.findings.map((f) => [f.rule.id, f]));

describe("assessSql on the sample dump", () => {
  it("finds every expected rule", () => {
    expect([...byId.keys()].sort()).toEqual(
      [
        "AUTH-DATA",
        "AUTH-FK",
        "AUTH-REF",
        "AUTH-TRIGGER",
        "CRON-JOB",
        "EXT-NO-EQUIVALENT",
        "EXT-VERIFY",
        "GRANT-MISSING",
        "GRANT-ROLE",
        "NET-CALL",
        "POLICY-CLAIMS",
        "REALTIME",
        "RLS",
        "ROLE-DDL",
        "STORAGE",
        "VAULT-USE",
      ].sort(),
    );
  });

  it("flags foreign keys to auth.users in CREATE and ALTER TABLE", () => {
    const fk = byId.get("AUTH-FK")!;
    expect(fk.count).toBe(2);
    expect(fk.objects).toEqual(["public.posts", "public.profiles"]);
  });

  it("flags the trigger on auth.users as a blocker", () => {
    const t = byId.get("AUTH-TRIGGER")!;
    expect(t.rule.severity).toBe("blocker");
    expect(t.objects).toEqual(["on_auth_user_created"]);
  });

  it("names the extensions by rule", () => {
    expect(byId.get("EXT-NO-EQUIVALENT")!.objects).toEqual(["pg_cron", "pg_net"]);
    expect(byId.get("EXT-VERIFY")!.objects).toEqual(["uuid-ossp", "vector"]);
  });

  it("ignores plpgsql", () => {
    expect(result.inventory.extensions).toContain("plpgsql");
    expect(byId.get("EXT-VERIFY")!.objects).not.toContain("plpgsql");
  });

  it("detects calls hidden in dollar-quoted function bodies", () => {
    expect(byId.get("NET-CALL")!.count).toBe(1);
  });

  it("sees realtime opt-in but not the publication ownership boilerplate", () => {
    const r = byId.get("REALTIME")!;
    expect(r.count).toBe(1);
    expect(r.objects).toEqual(["public.posts"]);
  });

  it("flags only unknown roles in grants", () => {
    expect(byId.get("GRANT-ROLE")!.objects).toEqual(["supabase_admin"]);
  });

  it("flags tables that have no grant to authenticated", () => {
    const g = byId.get("GRANT-MISSING")!;
    expect(g.count).toBe(2);
    expect(g.objects).toEqual(["public.posts", "public.profiles"]);
  });

  it("accepts table-level, schema-wide and default-privilege grants", () => {
    const create = "CREATE TABLE public.a (id int);\n";
    const missing = (sql: string): number => assessSql(sql).findings.filter((f) => f.rule.id === "GRANT-MISSING").length;
    expect(missing(create)).toBe(1);
    expect(missing(create + "GRANT SELECT ON TABLE public.a TO authenticated;")).toBe(0);
    expect(missing(create + "GRANT SELECT ON public.a TO anon, authenticated;")).toBe(0);
    expect(missing(create + "GRANT ALL ON ALL TABLES IN SCHEMA public TO authenticated;")).toBe(0);
    expect(missing(create + "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO authenticated;")).toBe(0);
    expect(missing(create + "GRANT USAGE ON SCHEMA public TO authenticated;")).toBe(1);
    expect(missing(create + "GRANT SELECT ON public.a TO anon;")).toBe(1);
  });

  it("counts managed-schema DDL without judging it", () => {
    expect(result.inventory.managedBoilerplate).toBeGreaterThanOrEqual(3);
    expect(byId.get("GRANT-ROLE")!.count).toBe(1);
  });

  it("counts inventory", () => {
    const inv = result.inventory;
    expect(inv.tables).toBe(2);
    expect(inv.views).toBe(1);
    expect(inv.functions).toBe(1);
    expect(inv.triggers).toBe(1);
    expect(inv.policies).toBe(3);
    expect(inv.rlsTables).toBe(1);
    expect(inv.copyBlocks).toBe(2);
    expect(inv.inserts).toBe(1);
  });

  it("sums hits per severity", () => {
    expect(result.counts.blocker).toBe(2);
    expect(result.counts.info).toBe(byId.get("RLS")!.count);
  });
});

describe("severity thresholds", () => {
  it("compares findings against a threshold", () => {
    expect(hasFindingsAtOrAbove(result, "blocker")).toBe(true);
    expect(hasFindingsAtOrAbove(assessSql("CREATE TABLE public.a (id int);"), "manual")).toBe(true);
    expect(
      hasFindingsAtOrAbove(assessSql("CREATE TABLE public.a (id int);\nGRANT SELECT ON public.a TO authenticated;"), "info"),
    ).toBe(false);
    expect(hasFindingsAtOrAbove(assessSql("CREATE EXTENSION vector;"), "blocker")).toBe(false);
    expect(hasFindingsAtOrAbove(assessSql("CREATE EXTENSION vector;"), "review")).toBe(true);
  });
});

describe("reports", () => {
  it("never leaks table data or statement text", () => {
    const json = renderJson(result, "2026-01-01T00:00:00.000Z");
    const md = renderMarkdown(result, "2026-01-01T00:00:00.000Z");
    for (const secret of ["alice@example.com", "bob@example.com", "s3cr3t", "example.com/hook"]) {
      expect(json).not.toContain(secret);
      expect(md).not.toContain(secret);
    }
  });

  it("renders valid JSON and a readable markdown report", () => {
    const parsed = JSON.parse(renderJson(result, "t")) as { tool: string; findings: unknown[] };
    expect(parsed.tool).toBe("sup2amp");
    expect(parsed.findings.length).toBe(result.findings.length);
    const md = renderMarkdown(result, "t");
    expect(md).toContain("# sup2amp assessment");
    expect(md).toContain("[blocker] AUTH-TRIGGER");
    expect(md).toContain("not affiliated");
  });
});
