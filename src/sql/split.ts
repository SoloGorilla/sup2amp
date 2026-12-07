/**
 * Minimal PostgreSQL statement splitter for pg_dump / migration files.
 *
 * It understands just enough SQL lexing to split on `;` safely: line and
 * (nested) block comments, single-quoted strings (including E'' escapes),
 * double-quoted identifiers, dollar-quoted bodies, psql meta-commands and
 * `COPY ... FROM stdin` data blocks. It is not a SQL parser.
 */

export interface Statement {
  /** Statement text with comments removed, trimmed, without the final `;`. */
  text: string;
  /**
   * Lower-cased copy for matching: whitespace collapsed, identifier quotes
   * removed, string literals and dollar-quoted bodies replaced by `''`.
   */
  norm: string;
  /** 1-based line on which the statement starts. */
  line: number;
}

const IDENT_CHAR = /[A-Za-z0-9_$\u0080-￿]/;
const DOLLAR_TAG = /\$([A-Za-z_\u0080-￿][A-Za-z0-9_\u0080-￿]*)?\$/y;

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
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

  const finish = (): void => {
    const text = raw.trim();
    if (text.length > 0) {
      const normalized = norm.replace(/\s+/g, " ").trim().toLowerCase();
      out.push({ text, norm: normalized, line: startLine });
    }
    raw = "";
    norm = "";
    startLine = 0;
  };

  /** After `COPY ... FROM stdin;` skip the data lines up to the `\.` terminator. */
  const skipCopyData = (): void => {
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
      if (current === "\\.") return;
    }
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
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          if (sql[i] === "\n") line++;
          i++;
        }
      }
      raw += " ";
      norm += " ";
      continue;
    }

    // Single-quoted string; E'...' strings allow backslash escapes.
    if (c === "'") {
      const prev = i > 0 ? sql[i - 1]! : "";
      const prev2 = i > 1 ? sql[i - 2]! : "";
      const escapeString = (prev === "E" || prev === "e") && !(prev2 !== "" && IDENT_CHAR.test(prev2));
      const start = i;
      i++;
      while (i < n) {
        if (escapeString && sql[i] === "\\") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      appendToken(sql.slice(start, i), "''");
      continue;
    }

    // Double-quoted identifier.
    if (c === '"') {
      const start = i;
      i++;
      while (i < n) {
        if (sql[i] === '"') {
          if (sql[i + 1] === '"') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      const chunk = sql.slice(start, i);
      appendToken(chunk, chunk.slice(1, chunk.endsWith('"') ? -1 : undefined).replace(/""/g, '"'));
      continue;
    }

    // Dollar-quoted body: $tag$ ... $tag$
    if (c === "$" && !(i > 0 && IDENT_CHAR.test(sql[i - 1]!))) {
      DOLLAR_TAG.lastIndex = i;
      const m = DOLLAR_TAG.exec(sql);
      if (m) {
        const tag = m[0];
        const close = sql.indexOf(tag, i + tag.length);
        const stop = close === -1 ? n : close + tag.length;
        appendToken(sql.slice(i, stop), "''");
        i = stop;
        continue;
      }
    }

    // Statement terminator.
    if (c === ";") {
      const copyStdin = /^copy\b.*\bfrom stdin\b/.test(norm.replace(/\s+/g, " ").trim().toLowerCase());
      finish();
      i++;
      if (copyStdin) skipCopyData();
      continue;
    }

    if (startLine === 0 && !/\s/.test(c)) startLine = line;
    raw += c;
    norm += c;
    if (c === "\n") line++;
    i++;
  }

  finish();
  return out;
}
