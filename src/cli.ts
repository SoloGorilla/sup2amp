#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { Command, InvalidArgumentError } from "commander";
import { assessSql, hasFindingsAtOrAbove } from "./assess/assess.js";
import { renderJson, renderMarkdown } from "./assess/report.js";
import { SEVERITY_ORDER } from "./assess/rules.js";
import type { Severity } from "./assess/rules.js";
import { VERSION } from "./version.js";

const DISCLAIMER =
  "sup2amp is an independent project and is not affiliated with or endorsed by Supabase or Amazon Web Services.";

function parseSeverity(value: string): Severity {
  if ((SEVERITY_ORDER as readonly string[]).includes(value)) return value as Severity;
  throw new InvalidArgumentError(`Expected one of: ${SEVERITY_ORDER.join(", ")}`);
}

function parseFormat(value: string): "md" | "json" {
  if (value === "md" || value === "json") return value;
  throw new InvalidArgumentError("Expected md or json");
}

function readInput(path: string): string {
  const raw = path === "-" ? readFileSync(0, "utf8") : readFileSync(path, "utf8");
  return raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
}

const program = new Command();
program
  .name("sup2amp")
  .description(`Assess and migrate Supabase projects to AWS Amplify Gen 3.\n${DISCLAIMER}`)
  .version(VERSION);

program
  .command("assess")
  .description("Read a SQL dump and report what will and will not carry over to Amplify Gen 3 (read-only, runs locally)")
  .argument("<dump.sql>", "path to a schema or full SQL dump, or - for stdin")
  .option("-f, --format <format>", "report format: md or json", parseFormat, "md")
  .option("-o, --out <file>", "write the report to a file instead of stdout")
  .option(
    "--fail-on <severity>",
    "exit with code 2 if a finding at this severity or worse exists (blocker, manual, review, info)",
    parseSeverity,
  )
  .action(
    (
      dump: string,
      opts: { format: "md" | "json"; out?: string; failOn?: Severity },
    ) => {
      let sql: string;
      try {
        sql = readInput(dump);
      } catch (err) {
        process.stderr.write(`sup2amp: cannot read ${dump}: ${(err as Error).message}\n`);
        process.exitCode = 1;
        return;
      }
      const result = assessSql(sql, dump === "-" ? "<stdin>" : dump);
      const generatedAt = new Date().toISOString();
      const report = opts.format === "json" ? renderJson(result, generatedAt) : renderMarkdown(result, generatedAt);
      if (opts.out) {
        writeFileSync(opts.out, report, "utf8");
        process.stderr.write(`sup2amp: wrote ${opts.out}\n`);
      } else {
        process.stdout.write(report);
      }
      if (opts.failOn && hasFindingsAtOrAbove(result, opts.failOn)) process.exitCode = 2;
    },
  );

const PLANNED: ReadonlyArray<readonly [string, string]> = [
  ["schema", "Convert and apply the schema to an Amplify Gen 3 database"],
  ["users", "Create users without passwords and build the old-id to new-id mapping"],
  ["data", "Copy table data, remapping user ids"],
  ["codemod", "Rewrite supabase-js auth calls to the Amplify Gen 3 client"],
  ["storage", "Scaffold Storage to S3 migration"],
  ["functions", "Scaffold Edge Functions to route handlers or Lambda"],
  ["verify", "Compare source and target after a migration"],
];

for (const [name, description] of PLANNED) {
  program
    .command(name)
    .description(`(planned) ${description}`)
    .action(() => {
      process.stderr.write(`sup2amp ${name}: not implemented yet. See the roadmap in README.md.\n`);
      process.exitCode = 1;
    });
}

program.parse();
