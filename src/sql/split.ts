/**
 * Minimal PostgreSQL statement splitter for pg_dump / migration files.
 *
 * It understands just enough SQL lexing to split on `;` safely: line and
 * (nested) block comments, single-quoted strings (including E'' escapes),
 * double-quoted identifiers, dollar-quoted bodies, psql meta-commands and
 * `COPY ... FROM stdin` data blocks. It is not a SQL parser.
 */

import { normIdent, unquote } from "./ident.js";

export interface Statement {
  /** Statement text with top-level comments removed, trimmed, without the final `;`. */
  text: string;
  /**
   * Copy for matching the statement's own structure. Whitespace is collapsed
   * and unquoted words are lower-cased. A double-quoted identifier loses its
   * quotes when it is a plain lower-case name (`"posts"` → `posts`) and keeps
   * them and its case otherwise (`"User"`). String literals and dollar-quoted
   * bodies are replaced by `''`.
   */
  norm: string;
  /**
   * Copy for finding references in code. Dollar-quoted bodies (function
   * bodies, cron commands) are included and lexed the same way; string
   * literals become `''` and comments are dropped, so a name that only
   * appears inside a string or a comment does not count. All lower-case,
   * identifier quotes removed, whitespace collapsed.
   */
  code: string;
  /** 1-based line on which the statement starts. */
  line: number;
  /** For `COPY ... FROM stdin`: number of data rows that followed the statement. */
  rows?: number;
}

const IDENT_CHAR = /[A-Za-z0-9_$\u0080-￿]/;
const DOLLAR_TAG = /\$([A-Za-z_\u0080-￿][A-Za-z0-9_\u0080-￿]*)?\$/y;

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

/** Index just past the single-quoted string that starts at `i`. */
function stringEnd(s: string, i: number): number {
  const prev = i > 0 ? s[i - 1]! : "";
  const prev2 = i > 1 ? s[i - 2]! : "";
  const escapes = (prev === "E" || prev === "e") && !(prev2 !== "" && IDENT_CHAR.test(prev2));
  let j = i + 1;
  while (j < s.length) {
    if (escapes && s[j] === "\\") {
      j += 2;
      continue;
    }
    if (s[j] === "'") {
      if (s[j + 1] === "'") {
        j += 2;
        continue;
      }
      return j + 1;
    }
    j++;
  }
  return s.length;
}

/** Index just past the double-quoted identifier that starts at `i`. */
function quotedIdentEnd(s: string, i: number): number {
  let j = i + 1;
  while (j < s.length) {
    if (s[j] === '"') {
      if (s[j + 1] === '"') {
        j += 2;
        continue;
      }
      return j + 1;
    }
    j++;
  }
  return s.length;
}

/** Index just past the (possibly nested) block comment that starts at `i`. */
function blockCommentEnd(s: string, i: number): number {
  let depth = 1;
  let j = i + 2;
  while (j < s.length && depth > 0) {
    if (s[j] === "/" && s[j + 1] === "*") {
      depth++;
      j += 2;
    } else if (s[j] === "*" && s[j + 1] === "/") {
      depth--;
      j += 2;
    } else {
      j++;
    }
  }
  return j;
}

interface DollarQuote {
  /** Start of the body (just past the opening tag). */
  bodyStart: number;
  /** End of the body (start of the closing tag, or end of input). */
  bodyEnd: number;
  /** Index just past the closing tag. */
  end: number;
}

/** The dollar-quoted string that starts at `i`, if any. */
function dollarQuoteAt(s: string, i: number): DollarQuote | undefined {
  if (s[i] !== "$" || (i > 0 && IDENT_CHAR.test(s[i - 1]!))) return undefined;
  DOLLAR_TAG.lastIndex = i;
  const m = DOLLAR_TAG.exec(s);
  if (!m) return undefined;
  const tag = m[0];
  const bodyStart = i + tag.length;
  const close = s.indexOf(tag, bodyStart);
  return close === -1
    ? { bodyStart, bodyEnd: s.length, end: s.length }
    : { bodyStart, bodyEnd: close, end: close + tag.length };
}

/** The `code` form of a piece of SQL; see {@link Statement.code}. */
export function codeOf(s: string): string {
  let out = "";
  let i = 0;
  const n = s.length;
  while (i < n) {
    const c = s[i]!;
    if (c === "-" && s[i + 1] === "-") {
      const eol = s.indexOf("\n", i);
      i = eol === -1 ? n : eol;
      out += " ";
      continue;
    }
    if (c === "/" && s[i + 1] === "*") {
      i = blockCommentEnd(s, i);
      out += " ";
      continue;
    }
    if (c === "'") {
      i = stringEnd(s, i);
      out += "''";
      continue;
    }
    if (c === '"') {
      const end = quotedIdentEnd(s, i);
      out += unquote(s.slice(i, end));
      i = end;
      continue;
    }
    if (c === "$") {
      const d = dollarQuoteAt(s, i);
      if (d) {
        out += ` ${codeOf(s.slice(d.bodyStart, d.bodyEnd))} `;
        i = d.end;
        continue;
      }
    }
    out += c;
    i++;
  }
  return out.replace(/\s+/g, " ").trim().toLowerCase();
}

export function splitStatements(sql: string): Statement[] {
  const out: Statement[] = [];
  const n = sql.length;
  let raw = "";
  let norm = "";
  let line = 1;
  let startLine = 0;
  let i = 0;

  const hasContent = (): boolean => raw.trim().length > 0;

  /** Append a token that may span lines (string, quoted identifier, dollar body). */
  const appendToken = (rawChunk: string, normChunk: string): void => {
    if (startLine === 0) startLine = line;
    raw += rawChunk;
    norm += normChunk;
    line += countNewlines(rawChunk);
  };

  const finish = (): Statement | undefined => {
    const text = raw.trim();
    let stmt: Statement | undefined;
    if (text.length > 0) {
      stmt = { text, norm: norm.replace(/\s+/g, " ").trim(), code: codeOf(text), line: startLine };
      out.push(stmt);
    }
    raw = "";
    norm = "";
    startLine = 0;
    return stmt;
  };

  /** After `COPY ... FROM stdin;` skip the data lines up to the `\.` terminator and count them. */
  const skipCopyData = (): number => {
    let rows = 0;
    // Move to the start of the next line.
    while (i < n && sql[i] !== "\n") i++;
    if (i < n) {
      i++;
      line++;
    }
    while (i < n) {
      let eol = sql.indexOf("\n", i);
      if (eol === -1) eol = n;
      const current = sql.slice(i, eol).replace(/\r$/, "");
      i = Math.min(eol + 1, n);
      line++;
      if (current === "\\.") return rows;
      rows++;
    }
    return rows;
  };

  while (i < n) {
    const c = sql[i]!;
    const atLineStart = i === 0 || sql[i - 1] === "\n";

    // psql meta-commands such as \connect or \restrict.
    if (c === "\\" && atLineStart && !hasContent()) {
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }

    // Line comment.
    if (c === "-" && sql[i + 1] === "-") {
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }

    // Block comment (PostgreSQL allows nesting).
    if (c === "/" && sql[i + 1] === "*") {
      const end = blockCommentEnd(sql, i);
      line += countNewlines(sql.slice(i, end));
      i = end;
      raw += " ";
      norm += " ";
      continue;
    }

    // Single-quoted string; E'...' strings allow backslash escapes.
    if (c === "'") {
      const end = stringEnd(sql, i);
      appendToken(sql.slice(i, end), "''");
      i = end;
      continue;
    }

    // Double-quoted identifier.
    if (c === '"') {
      const end = quotedIdentEnd(sql, i);
      const chunk = sql.slice(i, end);
      appendToken(chunk, normIdent(chunk));
      i = end;
      continue;
    }

    // Dollar-quoted body: $tag$ ... $tag$
    if (c === "$") {
      const d = dollarQuoteAt(sql, i);
      if (d) {
        appendToken(sql.slice(i, d.end), "''");
        i = d.end;
        continue;
      }
    }

    // Statement terminator.
    if (c === ";") {
      const copyStdin = /^copy\b.*\bfrom stdin\b/.test(norm.replace(/\s+/g, " ").trim());
      const stmt = finish();
      i++;
      if (copyStdin) {
        const rows = skipCopyData();
        if (stmt) stmt.rows = rows;
      }
      continue;
    }

    if (startLine === 0 && !/\s/.test(c)) startLine = line;
    raw += c;
    norm += c.toLowerCase();
    if (c === "\n") line++;
    i++;
  }

  finish();
  return out;
}
