'use strict';
/*
 * model.js — the shared audit model and fragment merging.
 *
 * A fragment is what one input file produces. The CLI merges fragments
 * in input order (later files win where migration semantics say so).
 *
 * Table:   { full, schema, name, rls: true|false|null, source, line,
 *            live?: true when the state came from a pg_class export —
 *            live state wins over migration SQL at merge time }
 * Policy:  { name, table, cmd, roles: [..]|null, using, check,
 *            source, line, raw }
 *          roles === null means "no TO clause" (Postgres: PUBLIC).
 * GrantOp: { op: 'grant'|'revoke', table, role, privs: [..], source, line }
 * Bucket:  { id, isPublic, source, line }
 * View:    { full, materialized, securityInvoker, source, line }
 * Func:    { full, name, args, definer, searchPathPinned, bodyHasUid,
 *            trustsParam, source, line }
 */

function emptyModel() {
  return {
    tables: new Map(),
    policies: [],
    grantOps: [],
    buckets: new Map(),
    views: new Map(),
    functions: new Map(),
  };
}

function policyKey(p) { return p.table + '|' + p.name; }

function mergeInto(model, frag) {
  for (const [full, t] of frag.tables) {
    const cur = model.tables.get(full);
    if (!cur) { model.tables.set(full, { ...t }); continue; }
    if (t.live) {
      // pg_class state is the live truth: it always applies, and once
      // a table is live-stamped, migration fragments no longer move it.
      if (t.rls !== null) { cur.rls = t.rls; cur.source = t.source; cur.line = t.line; }
      cur.live = true;
      if (t.forceRls != null) cur.forceRls = t.forceRls;
    } else if (!cur.live && t.rls !== null && t.rlsTouched) {
      cur.rls = t.rls; cur.source = t.source; cur.line = t.line;
    }
  }
  for (const p of frag.policies) {
    const i = model.policies.findIndex((q) => policyKey(q) === policyKey(p));
    if (i >= 0) model.policies[i] = p; else model.policies.push(p);
  }
  model.grantOps.push(...frag.grantOps);
  for (const [id, b] of frag.buckets) model.buckets.set(id, b);
  for (const [full, v] of frag.views) model.views.set(full, v);
  for (const [full, f] of frag.functions) model.functions.set(full, f);
  return model;
}

/* Final grant state: Map table -> Map role -> { privs:Set, source, line } */
function finalGrants(model) {
  const state = new Map();
  for (const op of model.grantOps) {
    if (!state.has(op.table)) state.set(op.table, new Map());
    const byRole = state.get(op.table);
    if (!byRole.has(op.role)) byRole.set(op.role, { privs: new Set(), source: op.source, line: op.line });
    const rec = byRole.get(op.role);
    if (op.op === 'grant') { op.privs.forEach((p) => rec.privs.add(p)); rec.source = op.source; rec.line = op.line; }
    else op.privs.forEach((p) => rec.privs.delete(p));
  }
  return state;
}

module.exports = { emptyModel, mergeInto, finalGrants, policyKey };
