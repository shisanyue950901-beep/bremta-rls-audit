'use strict';
/*
 * parse-policies.js — parse a pg_policies export (CSV or JSON) into a
 * model fragment. Expected columns (the checklist §2 inventory query):
 *   schemaname, tablename, policyname, roles, cmd, qual, with_check
 *
 * An export carries no RLS-enabled state, so tables enter the model
 * with rls = null (unknown) and table-level rules stay silent.
 */

const { emptyModel } = require('./model');
const { splitTable } = require('./lexer');

function parseCsv(text) {
  const rows = [];
  let row = [], field = '', inQ = false;
  const s = String(text);
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else inQ = false; }
      else field += c;
      continue;
    }
    if (c === '"') inQ = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field); field = ''; rows.push(row); row = []; }
    else if (c !== '\r') field += c;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.length && r.some((c) => c.trim() !== ''));
}

function parseRoles(v) {
  if (v == null) return null;
  const s = String(v).trim();
  if (!s) return null;
  const inner = s.replace(/^\{/, '').replace(/\}$/, '');
  if (!inner.trim()) return [];
  return inner.split(',').map((r) => r.trim().replace(/^"|"$/g, '').toLowerCase()).filter(Boolean);
}

function rowToPolicy(r, source, line) {
  const schema = (r.schemaname || 'public').trim().toLowerCase();
  const tableName = (r.tablename || '').trim();
  if (!tableName) return null;
  const full = schema + '.' + tableName;
  const nil = (v) => (v == null || String(v).trim() === '' ? null : String(v));
  return {
    name: (r.policyname || '').trim(),
    table: full,
    cmd: (r.cmd || 'ALL').trim().toUpperCase(),
    roles: parseRoles(r.roles),
    using: nil(r.qual),
    check: nil(r.with_check),
    source, line,
    raw: '',
  };
}

function parsePolicies(text, source, format) {
  const frag = emptyModel();
  let records = [];
  if (format === 'json') {
    const data = JSON.parse(text);
    const arr = Array.isArray(data) ? data : (data.rows || data.policies || []);
    records = arr.map((r, i) => {
      const lower = {};
      for (const k of Object.keys(r)) lower[k.toLowerCase()] = r[k];
      return { r: lower, line: i + 1 };
    });
  } else {
    const rows = parseCsv(text);
    if (!rows.length) return frag;
    const header = rows[0].map((h) => h.trim().toLowerCase());
    records = rows.slice(1).map((cells, i) => {
      const r = {};
      header.forEach((h, j) => { r[h] = cells[j]; });
      return { r, line: i + 2 };
    });
  }
  for (const { r, line } of records) {
    const p = rowToPolicy(r, source, line);
    if (!p) continue;
    frag.policies.push(p);
    if (!frag.tables.has(p.table)) {
      const { schema, name } = splitTable(p.table);
      frag.tables.set(p.table, { full: p.table, schema, name, rls: null, rlsTouched: false, source, line });
    }
  }
  return frag;
}

module.exports = { parsePolicies, parseCsv };
