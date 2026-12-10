/**
 * Identifier helpers for the `norm` form produced by `splitStatements`.
 *
 * In `norm`, an identifier is either a plain lower-case name (`posts`) or a
 * double-quoted one that keeps its case (`"User"`), following PostgreSQL's
 * folding rules: `Posts` and `"posts"` are the same table, `"Posts"` is not.
 */

/** Regex source for one identifier in `norm` (no capture group). */
export const ID = `(?:[a-z_\\u0080-\\uffff][a-z0-9_$\\u0080-\\uffff]*|"(?:[^"]|"")+")`;

/** Regex source for one identifier as a capture group. */
export const NAME = `(${ID})`;

/** Regex source for `name` or `schema.name`: two capture groups, the second empty without a schema. */
export const QNAME = `${NAME}(?:\\.${NAME})?`;

const PLAIN = /^[a-z_][a-z0-9_$]*$/;

/** Remove identifier quotes: `"User"` → `User`, `"a""b"` → `a"b`, `posts` → `posts`. */
export function unquote(id: string): string {
  if (!id.startsWith('"')) return id;
  return id.slice(1, id.length > 1 && id.endsWith('"') ? -1 : undefined).replace(/""/g, '"');
}

/** Form of a double-quoted identifier in `norm`: unquoted when it is a plain lower-case name, else kept as written. */
export function normIdent(quoted: string): string {
  const inner = unquote(quoted);
  return PLAIN.test(inner) ? inner : quoted;
}

/** `schema.name` for reports and lookups; without a schema the name is assumed to be in `public`. */
export function qualifiedName(first: string, second?: string): string {
  return second === undefined ? `public.${unquote(first)}` : `${unquote(first)}.${unquote(second)}`;
}

/** Split on commas that are not inside parentheses or double quotes. */
export function splitTopLevel(s: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quoted = false;
  let current = "";
  for (const ch of s) {
    if (ch === '"') quoted = !quoted;
    if (!quoted) {
      if (ch === "(") depth++;
      else if (ch === ")") depth--;
      else if (ch === "," && depth === 0) {
        if (current.trim().length > 0) parts.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (current.trim().length > 0) parts.push(current.trim());
  return parts;
}

const LIST_ITEM = new RegExp(`^(?:only )?${QNAME}`);

/** Qualified names from an object list such as `only public.a, b (col), "C"`. */
export function nameList(s: string): string[] {
  const out: string[] = [];
  for (const part of splitTopLevel(s)) {
    const m = LIST_ITEM.exec(part);
    if (m) out.push(qualifiedName(m[1]!, m[2]));
  }
  return out;
}
