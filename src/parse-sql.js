'use strict';
/*
 * parse-sql.js — parse one migration .sql file into a model fragment.
 *
 * Tracks, in document order: CREATE / ALTER (enable|disable RLS) /
 * DROP TABLE; CREATE / DROP / ALTER POLICY; GRANT / REVOKE on tables;
 * storage.buckets inserts and public-flag updates; CREATE VIEW;
 * CREATE FUNCTION (definer / search_path / identity source).
 */

const {
  lexTexts, makeLineOf, NAME_RE, normTable, splitTable,
  extractStatement, extractParen, oneLine,
} = require('./lexer');
const { emptyModel } = require('./model');

function clauseExpr(rest, kw) {
  const mm = new RegExp('\\b' + kw.replace(' ', '\\s+') + '\\s*\\(', 'i').exec(rest);
  if (!mm) return null;
  return extractParen(rest, mm.index + mm[0].length - 1);
}

function normPolicyName(raw) {
  return raw.charAt(0) === '"' ? raw.slice(1, -1) : raw.toLowerCase();
}

/* Split a values tuple on top-level commas (strings and parens aware). */
function splitValues(s) {
  const out = [];
  let depth = 0, inStr = false, last = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inStr) { if (c === "'") { if (s[i + 1] === "'") i++; else inStr = false; } continue; }
    if (c === "'") inStr = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === ',' && depth === 0) { out.push(s.slice(last, i)); last = i + 1; }
  }
  out.push(s.slice(last));
  return out.map((v) => v.trim());
}

function unquote(v) {
  const m = String(v).trim().match(/^'((?:[^']|'')*)'$/);
  return m ? m[1].replace(/''/g, "'") : null;
}

function parseSql(text, source) {
  const frag = emptyModel();
  const views = lexTexts(String(text || ''));
  const ddl = views.ddl, secret = views.secret;
  const lineOf = makeLineOf(ddl);
  let m;

  /* ---- table events, applied in document order ---- */
  const events = [];
  const reCreate = new RegExp('create\\s+(?:unlogged\\s+|temp(?:orary)?\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?' + NAME_RE, 'gi');
  while ((m = reCreate.exec(ddl))) events.push({ idx: m.index, kind: 'create', table: normTable(m[1]) });
  const reAlter = new RegExp('alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?' + NAME_RE, 'gi');
  while ((m = reAlter.exec(ddl))) {
    const st = extractStatement(ddl, m.index);
    const low = st.body.toLowerCase();
    const en = low.lastIndexOf('enable row level security');
    const dis = low.lastIndexOf('disable row level security');
    if (en > -1 || dis > -1) events.push({ idx: m.index, kind: en > dis ? 'enable' : 'disable', table: normTable(m[1]) });
  }
  const reDrop = new RegExp('drop\\s+table\\s+(?:if\\s+exists\\s+)?' + NAME_RE, 'gi');
  while ((m = reDrop.exec(ddl))) events.push({ idx: m.index, kind: 'drop', table: normTable(m[1]) });
  events.sort((a, b) => a.idx - b.idx);
  for (const ev of events) {
    if (ev.kind === 'drop') { frag.tables.delete(ev.table); continue; }
    let t = frag.tables.get(ev.table);
    if (!t) {
      const { schema, name } = splitTable(ev.table);
      t = { full: ev.table, schema, name, rls: false, rlsTouched: false, source, line: lineOf(ev.idx) };
      frag.tables.set(ev.table, t);
    }
    if (ev.kind === 'enable') { t.rls = true; t.rlsTouched = true; }
    if (ev.kind === 'disable') { t.rls = false; t.rlsTouched = true; }
  }

  /* ---- policies ---- */
  function parsePolicyBody(table, rest) {
    const low = rest.toLowerCase();
    const cmdM = low.match(/\bfor\s+(all|select|insert|update|delete)\b/);
    const cmd = cmdM ? cmdM[1].toUpperCase() : 'ALL';
    let roles = null;
    const toM = /\bto\s+((?:"[^"]+"|[a-z_][\w]*)(?:\s*,\s*(?:"[^"]+"|[a-z_][\w]*))*)/i.exec(rest);
    if (toM) roles = toM[1].split(',').map((r) => r.trim().replace(/"/g, '').toLowerCase());
    return { cmd, roles, using: clauseExpr(rest, 'using'), check: clauseExpr(rest, 'with check') };
  }

  const rePolicy = new RegExp('create\\s+policy\\s+("[^"]*"|[A-Za-z_][\\w]*)\\s+on\\s+' + NAME_RE, 'gi');
  const created = [];
  while ((m = rePolicy.exec(ddl))) {
    const st = extractStatement(ddl, m.index);
    const rest = st.body.slice(m[0].length);
    const parsed = parsePolicyBody(normTable(m[2]), rest);
    created.push({
      name: normPolicyName(m[1]), table: normTable(m[2]), ...parsed,
      source, line: lineOf(m.index), raw: oneLine(st.body, 300), idx: m.index,
    });
  }
  const reDropPol = new RegExp('drop\\s+policy\\s+(?:if\\s+exists\\s+)?("[^"]*"|[A-Za-z_][\\w]*)\\s+on\\s+' + NAME_RE, 'gi');
  const drops = [];
  while ((m = reDropPol.exec(ddl))) drops.push({ idx: m.index, name: normPolicyName(m[1]), table: normTable(m[2]) });
  let policies = created.filter((p) => !drops.some((d) => d.idx > p.idx && d.table === p.table && d.name === p.name));

  const reAlterPol = new RegExp('alter\\s+policy\\s+("[^"]*"|[A-Za-z_][\\w]*)\\s+on\\s+' + NAME_RE, 'gi');
  while ((m = reAlterPol.exec(ddl))) {
    const st = extractStatement(ddl, m.index);
    const rest = st.body.slice(m[0].length);
    const name = normPolicyName(m[1]), table = normTable(m[2]);
    const using = clauseExpr(rest, 'using'), check = clauseExpr(rest, 'with check');
    const target = policies.find((p) => p.table === table && p.name === name);
    if (target) {
      if (using != null) target.using = using;
      if (check != null) target.check = check;
    } else if (using != null || check != null) {
      policies.push({
        name, table, cmd: 'ALL', roles: null, using, check,
        source, line: lineOf(m.index), raw: oneLine(st.body, 300), idx: m.index,
      });
    }
  }
  policies.sort((a, b) => a.idx - b.idx);
  frag.policies = policies.map(({ idx, ...p }) => p);
  for (const p of frag.policies) {
    if (!frag.tables.has(p.table)) {
      const { schema, name } = splitTable(p.table);
      frag.tables.set(p.table, { full: p.table, schema, name, rls: null, rlsTouched: false, source: p.source, line: p.line });
    }
  }

  /* ---- grants / revokes on tables ---- */
  const reGrant = /\b(grant|revoke)\s+([\s\S]+?)\s+on\s+(table\s+)?/gi;
  while ((m = reGrant.exec(ddl))) {
    const afterOn = ddl.slice(reGrant.lastIndex);
    if (/^(schema|function|sequence|database|type|domain|all\s+tables)\b/i.test(afterOn)) continue;
    const nameM = new RegExp('^' + NAME_RE).exec(afterOn);
    if (!nameM) continue;
    const tail = afterOn.slice(nameM[0].length);
    const dirM = /^\s+(to|from)\s+([^;]+)/i.exec(tail);
    if (!dirM) continue;
    const isGrant = m[1].toLowerCase() === 'grant';
    if (isGrant !== (dirM[1].toLowerCase() === 'to')) continue;
    let privText = m[2].replace(/\([^)]*\)/g, ''); // drop column lists
    let privs = privText.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
    if (privs.some((p) => /^ALL/.test(p))) privs = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES'];
    privs = privs.filter((p) => ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES'].includes(p));
    if (!privs.length) continue;
    const roles = dirM[2].split(',').map((r) => r.trim().replace(/"/g, '').toLowerCase()).filter(Boolean);
    const table = normTable(nameM[1]);
    for (const role of roles) {
      frag.grantOps.push({ op: isGrant ? 'grant' : 'revoke', table, role, privs, source, line: lineOf(m.index) });
    }
  }

  /* ---- storage.buckets ---- */
  const reBucket = /insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*\(/gi;
  while ((m = reBucket.exec(ddl))) {
    const cols = m[1].split(',').map((c) => c.trim().replace(/"/g, '').toLowerCase());
    const idIdx = cols.indexOf('id'), pubIdx = cols.indexOf('public');
    if (idIdx === -1 || pubIdx === -1) continue;
    let pos = m.index + m[0].length - 1; // at the '(' of the first tuple
    for (;;) {
      const tuple = extractParen(secret, pos);
      const vals = splitValues(tuple);
      const id = unquote(vals[idIdx] || '');
      if (id != null) {
        frag.buckets.set(id, { id, isPublic: /^true$/i.test((vals[pubIdx] || '').trim()), source, line: lineOf(m.index) });
      }
      const rest = secret.slice(pos + tuple.length + 2);
      const next = rest.match(/^\s*,\s*\(/);
      if (!next) break;
      pos = pos + tuple.length + 2 + next[0].length - 1;
    }
  }
  const reBucketUpd = /update\s+storage\.buckets\s+set\s+public\s*=\s*(true|false)/gi;
  while ((m = reBucketUpd.exec(ddl))) {
    const st = extractStatement(secret, m.index);
    const idM = /where\s+id\s*=\s*'((?:[^']|'')*)'/i.exec(st.body);
    if (idM) {
      const id = idM[1].replace(/''/g, "'");
      frag.buckets.set(id, { id, isPublic: m[1].toLowerCase() === 'true', source, line: lineOf(m.index) });
    }
  }

  /* ---- views ---- */
  const reView = new RegExp('create\\s+(?:or\\s+replace\\s+)?(materialized\\s+)?view\\s+' + NAME_RE, 'gi');
  while ((m = reView.exec(ddl))) {
    const st = extractStatement(ddl, m.index);
    const full = normTable(m[2]);
    frag.views.set(full, {
      full, materialized: !!m[1],
      securityInvoker: /security_invoker\s*=\s*true/i.test(st.body),
      source, line: lineOf(m.index),
    });
  }

  /* ---- functions ---- */
  const reFunc = new RegExp('create\\s+(?:or\\s+replace\\s+)?function\\s+' + NAME_RE + '\\s*\\(', 'gi');
  while ((m = reFunc.exec(ddl))) {
    const openIdx = m.index + m[0].length - 1;
    const args = extractParen(ddl, openIdx);
    const st = extractStatement(ddl, m.index);
    const stSecret = secret.slice(st.start, st.end);
    const full = normTable(m[1]);
    const { name } = splitTable(full);
    const paramNames = args.split(',').map((a) => {
      const toks = a.trim().split(/\s+/).filter((t) => !/^(in|out|inout|variadic)$/i.test(t));
      return toks.length > 1 ? toks[0].replace(/"/g, '').toLowerCase() : null;
    }).filter(Boolean);
    const bodyText = secret.slice(openIdx + args.length + 2, st.end);
    const bodyHasUid = /auth\.uid\s*\(/.test(bodyText);
    const trustsParam = paramNames.some((pn) => new RegExp('\\b' + pn.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b').test(bodyText));
    frag.functions.set(full, {
      full, name, args: oneLine(args, 120),
      definer: /security\s+definer/i.test(st.body),
      searchPathPinned: /set\s+search_path/i.test(st.body),
      bodyHasUid, trustsParam,
      source, line: lineOf(m.index),
    });
  }

  return frag;
}

module.exports = { parseSql };
