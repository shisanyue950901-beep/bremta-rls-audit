'use strict';
/*
 * lexer.js — lexical views over raw SQL text.
 *
 * Produces two same-length views of the input (newlines preserved in
 * both, so offsets and line numbers line up across views):
 *   ddl    — comments and string literals blanked; quoted identifiers
 *            kept. Used for DDL structure parsing.
 *   secret — comments blanked, string contents kept. Used when a value
 *            matters (e.g. the id column of a storage.buckets insert).
 *
 * Handles: -- line comments, nested block comments, single-quoted
 * strings ('' escape), double-quoted identifiers, dollar-quoted
 * strings ($$ ... $$ and $tag$ ... $tag$).
 */

function lexTexts(sql) {
  const ddl = [], secret = [];
  let i = 0;
  const n = sql.length;
  const blank = (ch) => (ch === '\n' ? '\n' : ' ');
  function push(d, s) { ddl.push(d); secret.push(s); }

  while (i < n) {
    const c = sql[i], c2 = sql.substr(i, 2);
    if (c2 === '--') {
      while (i < n && sql[i] !== '\n') { push(blank(sql[i]), blank(sql[i])); i++; }
      continue;
    }
    if (c2 === '/*') {
      let depth = 0;
      while (i < n) {
        if (sql.substr(i, 2) === '/*') { depth++; push('  ', '  '); i += 2; }
        else if (sql.substr(i, 2) === '*/') { depth--; push('  ', '  '); i += 2; if (depth === 0) break; }
        else { push(blank(sql[i]), blank(sql[i])); i++; }
      }
      continue;
    }
    if (c === "'") {
      push(' ', c); i++;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") { push('  ', "''"); i += 2; continue; }
        if (sql[i] === "'") { push(' ', "'"); i++; break; }
        push(blank(sql[i]), sql[i]); i++;
      }
      continue;
    }
    if (c === '"') {
      push(c, c); i++;
      while (i < n) {
        if (sql[i] === '"' && sql[i + 1] === '"') { push('""', '""'); i += 2; continue; }
        push(sql[i], sql[i]); if (sql[i] === '"') { i++; break; } i++;
      }
      continue;
    }
    if (c === '$' && /^\$[A-Za-z_][\w]*\$|^\$\$/.test(sql.substr(i, 12))) {
      const tag = sql.substr(i).match(/^\$[\w]*\$/)[0];
      const close = sql.indexOf(tag, i + tag.length);
      const end = close === -1 ? n : close + tag.length;
      while (i < end) { push(blank(sql[i]), sql[i]); i++; }
      continue;
    }
    push(c, c); i++;
  }
  return { ddl: ddl.join(''), secret: secret.join('') };
}

/* offset -> 1-based line number */
function makeLineOf(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return function (idx) {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= idx) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };
}

/* A possibly-qualified SQL name: "quoted part" or bareword, dot separated. */
const NAME_RE = '((?:"[^"]+"|[A-Za-z_][\\w$]*)(?:\\s*\\.\\s*(?:"[^"]+"|[A-Za-z_][\\w$]*))*)';

/* Postgres folding: unquoted identifiers fold to lowercase, quoted keep case. */
function normTable(raw) {
  const parts = [];
  const re = /"([^"]+)"|([^."]+)/g;
  let m;
  while ((m = re.exec(raw))) {
    if (m[1] !== undefined) parts.push(m[1]);
    else parts.push(m[2].trim().toLowerCase());
  }
  const p = parts.filter((x) => x.length);
  if (!p.length) return raw;
  if (p.length === 1) return 'public.' + p[0];
  return p.slice(-2).join('.');
}

function splitTable(full) {
  const i = full.lastIndexOf('.');
  return i === -1 ? { schema: 'public', name: full } : { schema: full.slice(0, i), name: full.slice(i + 1) };
}

/* Statement text from `start` up to the first ';' outside double quotes. */
function extractStatement(text, start) {
  let inQ = false;
  for (let i = start; i < text.length; i++) {
    if (text[i] === '"') inQ = !inQ;
    if (text[i] === ';' && !inQ) return { body: text.slice(start, i), start, end: i };
  }
  return { body: text.slice(start), start, end: text.length };
}

/* Balanced-paren expression contents starting at the '(' at openIdx. */
function extractParen(text, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') { depth--; if (depth === 0) return text.slice(openIdx + 1, i); }
  }
  return text.slice(openIdx + 1);
}

function stripOuterParens(e) {
  e = String(e).trim();
  while (e.length > 1 && e[0] === '(' && e[e.length - 1] === ')') {
    let depth = 0, wraps = true;
    for (let i = 0; i < e.length; i++) {
      if (e[i] === '(') depth++;
      else if (e[i] === ')') { depth--; if (depth === 0 && i < e.length - 1) { wraps = false; break; } }
    }
    if (!wraps) break;
    e = e.slice(1, -1).trim();
  }
  return e;
}

/* Split on a top-level keyword (paren depth 0). kw is lowercase, e.g. 'or'. */
function splitTopLevel(e, kw) {
  const out = [];
  let depth = 0, last = 0;
  const low = e.toLowerCase(), needle = ' ' + kw + ' ';
  for (let i = 0; i < e.length; i++) {
    if (e[i] === '(') depth++;
    else if (e[i] === ')') depth--;
    else if (depth === 0 && low.substr(i, needle.length) === needle) {
      out.push(e.slice(last, i)); last = i + needle.length; i = last - 1;
    }
  }
  out.push(e.slice(last));
  return out;
}

function oneLine(s, max) {
  return String(s).replace(/\s+/g, ' ').trim().slice(0, max || 220);
}

module.exports = {
  lexTexts, makeLineOf, NAME_RE, normTable, splitTable,
  extractStatement, extractParen, stripOuterParens, splitTopLevel, oneLine,
};
