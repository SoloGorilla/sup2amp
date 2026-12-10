import { SEVERITY_ORDER } from "./rules.js";
import type { AssessResult } from "./assess.js";

const NOT_COVERED = [
  "Edge Functions (code lives outside the database)",
  "Storage objects (the files themselves) and bucket settings",
  "Auth configuration: providers, redirect URLs, email templates, MFA",
  "Secrets and environment variables",
  "Client code that uses supabase-js (planned: `sup2amp codemod`)",
  "Database size, row counts and performance",
];

function list(values: readonly (string | number)[]): string {
  return values.map((v) => `\`${v}\``).join(", ");
}

export function renderJson(result: AssessResult, generatedAt: string): string {
  return JSON.stringify({ generatedAt, ...result }, null, 2) + "\n";
}

export function renderMarkdown(result: AssessResult, generatedAt: string): string {
  const { inventory: inv, counts } = result;
  const out: string[] = [];

  out.push("# sup2amp assessment", "");
  out.push(`- Source: \`${result.source}\``);
  out.push(`- Generated: ${generatedAt} by sup2amp ${result.version}`);
  out.push("- Target: AWS Amplify Gen 3");
  out.push(
    "- Method: static, heuristic analysis of SQL text. It finds likely problems; it does not prove that a project will or will not work.",
    "",
  );

  out.push("## Summary", "", "| Severity | Hits | Meaning |", "| --- | ---: | --- |");
  const meaning: Record<string, string> = {
    blocker: "will not work as written",
    manual: "needs a migration step or a rewrite",
    review: "unverified, check before migrating",
    info: "expected to carry over",
  };
  for (const sev of SEVERITY_ORDER) out.push(`| ${sev} | ${counts[sev]} | ${meaning[sev]} |`);
  out.push("");

  out.push("## Inventory", "");
  out.push(`- Statements parsed: ${inv.statements}`);
  out.push(`- Tables: ${inv.tables}, views: ${inv.views}, functions: ${inv.functions}`);
  out.push(`- Triggers: ${inv.triggers}, RLS policies: ${inv.policies}, tables with RLS enabled: ${inv.rlsTables}`);
  out.push(`- Extensions: ${inv.extensions.length > 0 ? list(inv.extensions) : "none"}`);
  out.push(`- Data: ${inv.copyBlocks} COPY block(s) with ${inv.copyRows} row(s), ${inv.inserts} INSERT statement(s)`);
  if (inv.authUserRows > 0) {
    out.push(
      `- Users in auth.users: ${inv.authUserRows}. Each one has to be recreated in Amplify, and users who sign in with a password will need to set a new one.`,
    );
  }
  if (inv.managedBoilerplate > 0) {
    out.push(
      `- ${inv.managedBoilerplate} statement(s) in Supabase-managed schemas (auth, storage, realtime, …) were counted but not judged. For a cleaner report, dump only your own schema (for example \`--schema public\`).`,
    );
  }
  out.push("");

  out.push("## Findings", "");
  if (result.findings.length === 0) {
    out.push("No findings.", "");
  }
  for (const f of result.findings) {
    out.push(`### [${f.rule.severity}] ${f.rule.id}: ${f.rule.title} (${f.count})`, "");
    out.push(f.rule.advice, "");
    if (f.objects.length > 0) out.push(`- Objects: ${list(f.objects)}`);
    out.push(`- Lines: ${f.lines.join(", ")}${f.count > f.lines.length ? ", …" : ""}`, "");
  }

  out.push("## Not covered by this report", "");
  for (const item of NOT_COVERED) out.push(`- ${item}`);
  out.push("");
  out.push(
    "_sup2amp is an independent project and is not affiliated with or endorsed by Supabase or Amazon Web Services._",
    "",
  );
  return out.join("\n");
}
