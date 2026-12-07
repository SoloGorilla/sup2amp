import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { RULES } from "../src/assess/rules.js";

const read = (rel: string): string => readFileSync(new URL(rel, import.meta.url), "utf8");

describe("documentation", () => {
  const readme = read("../README.md");
  const compat = read("../docs/compatibility.md");

  it("lists every rule in the README", () => {
    for (const id of RULES.keys()) expect(readme, id).toContain(`\`${id}\``);
  });

  it("explains every rule in docs/compatibility.md", () => {
    // RLS-only and info rules may share a row; every rule id must still appear somewhere.
    for (const id of RULES.keys()) expect(compat, id).toContain(id);
  });
});
