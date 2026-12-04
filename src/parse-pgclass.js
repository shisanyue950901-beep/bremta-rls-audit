'use strict';
/*
 * parse-pgclass.js — parse a pg_class state export (CSV or JSON) into
 * a model fragment. Expected columns:
 *   schemaname (optional, defaults to public), relname,
 *   relrowsecurity, relforcerowsecurity (optional)
 *
 * Unlike a pg_policies export, this input carries the live RLS-enabled
 * state of each table, so tables enter the model with a real boolean
 * and table-coverage rules (NO-RLS / NO-POLICIES) apply. The state is
 * marked live: when fragments merge, pg_class state wins over
 * migration SQL, because the live database is the truth and the
 * migrations are the claim being reconciled against it.
 */

const { emptyModel } = require('./model');
const { parseCsv } = require('./parse-policies');

function parseBool(v) {
  if (v == null) return null;
  const s = String(v).trim().toLowerCase();
  if (['t', 'true', '1', 'yes'].includes(s)) return true;
  if (['f', 'false', '0', 'no'].includes(s)) return false;
  return null;
}

function looksLikePgClass(text, format) {
  try {
    if (format === 'json') {
      const data = JSON.parse(text);
      const arr = Array.isArray(data) ? data : (data.rows || []);
      if (!arr.length) return false;
      const keys = Object.keys(arr[0]).map((k) => k.toLowerCase());
      return keys.includes('relname') && keys.includes('relrowsecurity');
    }
    const rows = parseCsv(text);
    if (!rows.length) return false;
    const header = rows[0].map((h) => h.trim().toLowerCase());
    return header.includes('relname') && header.includes('relrowsecurity');
  } catch (e) {
    return false;
  }
}

function rowToTable(r, source, line) {
  const name = (r.relname || '').trim();
  if (!name) return null;
  const rls = parseBool(r.relrowsecurity);
  if (rls === null) return null;
  const schema = (r.schemaname || 'public').trim().toLowerCase() || 'public';
  const full = schema + '.' + name.toLowerCase();
  return {
    full, schema, name: name.toLowerCase(),
    rls, rlsTouched: true, live: true,
    forceRls: parseBool(r.relforcerowsecurity),
    source, line,
  };
}

function parsePgClass(text, source, format) {
  const frag = emptyModel();
  let records = [];
  if (format === 'json') {
    const data = JSON.parse(text);
    const arr = Array.isArray(data) ? data : (data.rows || []);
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
    const t = rowToTable(r, source, line);
    if (t) frag.tables.set(t.full, t);
  }
  return frag;
}

module.exports = { parsePgClass, looksLikePgClass };
