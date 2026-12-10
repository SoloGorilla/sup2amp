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

  it("accepts multi-table, quoted and column-level grants", () => {
    const tables = "CREATE TABLE public.a (id int);\nCREATE TABLE public.b (id int);\n";
    const missing = (sql: string): string[] =>
      assessSql(sql).findings.find((f) => f.rule.id === "GRANT-MISSING")?.objects ?? [];
    expect(missing(tables)).toEqual(["public.a", "public.b"]);
    expect(missing(tables + "GRANT SELECT ON TABLE public.a, public.b TO authenticated;")).toEqual([]);
    expect(missing(tables + "GRANT SELECT ON a, b TO anon, authenticated WITH GRANT OPTION;")).toEqual([]);
    expect(missing(tables + 'GRANT ALL ON TABLE "public"."a" TO "authenticated";')).toEqual(["public.b"]);
    expect(missing(tables + "GRANT SELECT (id), UPDATE (id) ON public.b TO authenticated;")).toEqual(["public.a"]);
    expect(missing(tables + "GRANT ALL ON SEQUENCE public.a TO authenticated;")).toEqual(["public.a", "public.b"]);
    expect(missing(tables + "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO authenticated;")).toEqual([]);
  });

  it("only checks grants for tables in public", () => {
    const r = assessSql("CREATE SCHEMA private;\nCREATE TABLE private.secrets (id int);");
    expect(r.findings.map((f) => f.rule.id)).not.toContain("GRANT-MISSING");
  });

  it("keeps the case of quoted table names (Prisma-style schemas)", () => {
    const r = assessSql(
      [
        'CREATE TABLE "public"."User" ("id" text PRIMARY KEY);',
        'CREATE TABLE "public"."Post" ("authorId" uuid REFERENCES "auth"."users"("id"));',
        'GRANT ALL ON TABLE public.user TO authenticated;',
        'ALTER TABLE "public"."Post" ENABLE ROW LEVEL SECURITY;',
      ].join("\n"),
    );
    const get = (id: string): string[] => r.findings.find((f) => f.rule.id === id)?.objects ?? [];
    expect(get("AUTH-FK")).toEqual(["public.Post"]);
    expect(get("GRANT-MISSING")).toEqual(["public.Post", "public.User"]);
    expect(get("RLS")).toEqual(["public.Post"]);
  });

  it("does not treat auth.users inside a string or comment as a reference", () => {
    const ids = (sql: string): string[] => assessSql(sql).findings.map((f) => f.rule.id);
    expect(ids("CREATE VIEW public.v AS SELECT 'auth.users' AS label;")).not.toContain("AUTH-REF");
    expect(ids("CREATE FUNCTION public.f() RETURNS int AS $$ -- not auth.users\n SELECT 1 $$ LANGUAGE sql;")).not.toContain(
      "AUTH-REF",
    );
    expect(ids("CREATE FUNCTION public.f() RETURNS int AS $$ SELECT count(*) FROM auth.users $$ LANGUAGE sql;")).toContain(
      "AUTH-REF",
    );
    expect(byId.get("AUTH-REF")!.count).toBe(1);
  });

  it("still sees JWT claims read through current_setting", () => {
    const r = assessSql(
      "CREATE POLICY p ON public.t USING ((current_setting('request.jwt.claims', true)::jsonb ->> 'role') = 'admin');",
    );
    expect(r.findings.find((f) => f.rule.id === "POLICY-CLAIMS")?.objects).toEqual(["public.t"]);
  });

  it("does not mistake CREATE USER MAPPING for a role", () => {
    const ids = (sql: string): string[] => assessSql(sql).findings.map((f) => f.rule.id);
    expect(ids("CREATE USER MAPPING FOR postgres SERVER s;")).not.toContain("ROLE-DDL");
    expect(ids('CREATE USER "Reporter";')).toContain("ROLE-DDL");
  });

  it("reads realtime publication lists", () => {
    const objects = (sql: string): string[] =>
      assessSql(sql).findings.find((f) => f.rule.id === "REALTIME")?.objects ?? [];
    expect(objects("ALTER PUBLICATION supabase_realtime ADD TABLE public.a, TABLE ONLY b;")).toEqual(["public.a", "public.b"]);
    expect(objects("ALTER PUBLICATION supabase_realtime ADD TABLES IN SCHEMA public;")).toEqual(["public.*"]);
    expect(objects("CREATE PUBLICATION supabase_realtime FOR ALL TABLES;")).toEqual(["all tables"]);
    expect(objects("ALTER PUBLICATION supabase_realtime DROP TABLE public.a;")).toEqual([]);
  });

  it("counts user rows without reading them", () => {
    expect(result.inventory.authUserRows).toBe(2);
    expect(result.inventory.copyRows).toBe(3);
    const r = assessSql("INSERT INTO auth.users (id, email) VALUES ('a', 'x'), ('b', now()), ('c', 'z');");
    expect(r.inventory.authUserRows).toBe(3);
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

describe("assessSql on a public-only Supabase-style dump", () => {
  const dump = readFileSync(new URL("./fixtures/supabase-public-dump.sql", import.meta.url), "utf8");
  const r = assessSql(dump, "supabase-public-dump.sql");
  const objects = (id: string): string[] | undefined => r.findings.find((f) => f.rule.id === id)?.objects;

  it("reports exactly the expected rules", () => {
    expect(r.findings.map((f) => f.rule.id).sort()).toEqual(
      ["AUTH-FK", "AUTH-TRIGGER-FN", "EXT-DEFAULT", "EXT-VERIFY", "RLS"].sort(),
    );
  });

  it("points at the sign-up hook even though the trigger itself is not in the dump", () => {
    expect(objects("AUTH-TRIGGER-FN")).toEqual(["public.handle_new_user"]);
  });

  it("separates default extensions from ones that need checking", () => {
    expect(objects("EXT-DEFAULT")).toEqual(["pg_graphql", "supabase_vault"]);
    expect(objects("EXT-VERIFY")).toEqual(["pgcrypto", "uuid-ossp"]);
  });

  it("sees the default grants, so nothing is missing and no unknown role is involved", () => {
    expect(objects("GRANT-MISSING")).toBeUndefined();
    expect(objects("GRANT-ROLE")).toBeUndefined();
  });

  it("names objects without quotes", () => {
    expect(objects("AUTH-FK")).toEqual(["public.profiles"]);
    expect(objects("RLS")).toEqual(["public.profiles"]);
    expect(r.inventory.policies).toBe(3);
    expect(r.inventory.tables).toBe(1);
    expect(r.inventory.functions).toBe(1);
  });

  it("drops the function finding when the trigger on auth.users is in the dump too", () => {
    const withTrigger = assessSql(
      dump + '\nCREATE OR REPLACE TRIGGER "on_auth_user_created" AFTER INSERT ON "auth"."users" FOR EACH ROW EXECUTE FUNCTION "public"."handle_new_user"();\n',
    );
    const ids = withTrigger.findings.map((f) => f.rule.id);
    expect(ids).toContain("AUTH-TRIGGER");
    expect(ids).not.toContain("AUTH-TRIGGER-FN");
  });
});
