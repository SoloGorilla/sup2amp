import { describe, expect, it } from "vitest";
import { splitStatements } from "../src/sql/split.js";

describe("splitStatements", () => {
  it("splits on semicolons and records start lines", () => {
    const s = splitStatements("SELECT 1;\n\nSELECT 2;\n");
    expect(s.map((x) => x.text)).toEqual(["SELECT 1", "SELECT 2"]);
    expect(s.map((x) => x.line)).toEqual([1, 3]);
  });

  it("ignores semicolons inside strings, quoted identifiers and E-strings", () => {
    const s = splitStatements(`SELECT 'a;b', "c;d", E'e\\'f;g';SELECT 2;`);
    expect(s).toHaveLength(2);
    expect(s[0]!.norm).toBe(`select '', "c;d", e''`);
  });

  it("keeps the case of quoted identifiers and drops quotes from plain ones", () => {
    const [s] = splitStatements(`CREATE TABLE "public"."User" ("Id" int, "name" text, Email text);`);
    expect(s!.norm).toBe(`create table public."User" ("Id" int, name text, email text)`);
  });

  it("builds a code view that includes dollar bodies but not strings or comments", () => {
    const [s] = splitStatements(
      "CREATE FUNCTION f() RETURNS void AS $fn$\n-- reads auth.users\nBEGIN PERFORM net.http_post('auth.users'); END; $fn$ LANGUAGE plpgsql;",
    );
    expect(s!.norm).not.toContain("net.http_post");
    expect(s!.code).toContain("perform net.http_post('')");
    expect(s!.code).not.toContain("auth.users");
  });

  it("counts COPY data rows", () => {
    const s = splitStatements("COPY public.t (a) FROM stdin;\n1\n2\n3\n\\.\nCOPY public.u (a) FROM stdin;\n\\.\n");
    expect(s.map((x) => x.rows)).toEqual([3, 0]);
  });

  it("treats doubled quotes as escapes", () => {
    const s = splitStatements("SELECT 'it''s; fine'; SELECT 2;");
    expect(s).toHaveLength(2);
  });

  it("ignores semicolons inside dollar-quoted bodies and keeps the raw text", () => {
    const s = splitStatements("CREATE FUNCTION f() RETURNS void AS $fn$ BEGIN PERFORM 1; END; $fn$ LANGUAGE plpgsql; SELECT 1;");
    expect(s).toHaveLength(2);
    expect(s[0]!.text).toContain("PERFORM 1;");
    expect(s[0]!.norm).toBe("create function f() returns void as '' language plpgsql");
  });

  it("does not mistake $1 parameters for dollar quotes", () => {
    const s = splitStatements("SELECT $1; SELECT $2;");
    expect(s).toHaveLength(2);
  });

  it("drops line comments and nested block comments", () => {
    const s = splitStatements("-- hello; world\nSELECT 1; /* a /* b; */ c; */ SELECT 2;");
    expect(s.map((x) => x.norm)).toEqual(["select 1", "select 2"]);
  });

  it("skips psql meta-commands", () => {
    const s = splitStatements("\\connect foo\nSELECT 1;");
    expect(s).toHaveLength(1);
    expect(s[0]!.line).toBe(2);
  });

  it("skips COPY ... FROM stdin data blocks, including semicolons and comment-like lines", () => {
    const sql = "COPY public.t (a) FROM stdin;\nx; DROP TABLE t;\n-- not a comment\n\\.\nSELECT 1;\n";
    const s = splitStatements(sql);
    expect(s.map((x) => x.norm)).toEqual(["copy public.t (a) from stdin", "select 1"]);
    expect(s[1]!.line).toBe(5);
  });

  it("keeps line numbers correct after multi-line strings", () => {
    const s = splitStatements("SELECT 'a\nb\nc';\nSELECT 2;");
    expect(s.map((x) => x.line)).toEqual([1, 4]);
  });

  it("returns a trailing statement without a final semicolon", () => {
    expect(splitStatements("SELECT 1")).toHaveLength(1);
  });
});
