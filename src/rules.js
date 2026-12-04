'use strict';
/*
 * rules.js — model → findings.
 *
 * Levels:
 *   red    — ironclad: the pattern is wide open on its face.
 *   orange — needs confirmation: dangerous shape, but a legitimate
 *            use is conceivable; a human must confirm intent.
 *   blue   — hardening: not a hole by itself, worth fixing while the
 *            schema is open.
 *
 * A finding never concludes that anything is "safe" or "secure"; the
 * absence of findings means only that this rule set found no issues.
 */

const { classify, isConstTrue, hasOrTrue } = require('./expr');
const { finalGrants } = require('./model');
const { oneLine } = require('./lexer');

const WRITE_CMDS = ['INSERT', 'UPDATE', 'DELETE', 'ALL'];
const USER_CONTENT_RE = /(upload|user|avatar|file|document|invoice|attachment|media|photo|export|backup)/i;

function policyEvidence(p) {
  if (p.raw) return p.raw;
  const bits = [`cmd=${p.cmd}`, `roles=${p.roles ? '{' + p.roles.join(',') + '}' : '(none)'}`];
  if (p.using != null) bits.push(`qual=${p.using}`);
  if (p.check != null) bits.push(`with_check=${p.check}`);
  return bits.join(' ');
}

function audit(model) {
  const findings = [];
  const add = (f) => findings.push(f);

  /* ---------- per-policy rules ---------- */
  for (const p of model.policies) {
    if (p.roles && p.roles.length === 1 && p.roles[0] === 'service_role') continue; // inert: service_role bypasses RLS by design
    const toPublic = p.roles == null || p.roles.includes('public');
    const toAnon = p.roles != null && p.roles.includes('anon');
    const anonFacing = toPublic || toAnon;
    const base = {
      table: p.table, policy: p.name, cmd: p.cmd, source: p.source, line: p.line,
      evidence: policyEvidence(p),
      fixData: { table: p.table, policyName: p.name, cmd: p.cmd, roles: p.roles, using: p.using, check: p.check },
    };
    let red = false;

    const u = classify(p.using), c = classify(p.check);

    if (u.nullUid || c.nullUid) {
      red = true;
      add({
        ...base, level: 'red', rule: 'NULL-UID-BRANCH', fixRef: 'F2',
        title: `Policy "${p.name}" on ${p.table} has an auth.uid() IS NULL branch`,
        impact: 'When no user is signed in, auth.uid() is null, the branch is true, and the policy returns rows to anonymous callers holding only the public anon key.',
      });
    }
    if (u.orTrue || c.orTrue) {
      red = true;
      add({
        ...base, level: 'red', rule: 'OR-TRUE', fixRef: 'F1',
        title: `Policy "${p.name}" on ${p.table} appends OR true to its condition`,
        impact: 'The OR true makes the real condition dead code: the policy lets every caller in its role scope through, for every row.',
      });
    }

    // constant-true conditions (whole expression), per clause.
    // An expression that is true only via an OR true branch is already
    // reported as OR-TRUE above; don't double-report it here.
    const bareConstTrue = (e) => isConstTrue(e) && !hasOrTrue(e);
    const constClauses = [];
    if (p.using != null && bareConstTrue(p.using)) constClauses.push('USING');
    if (p.check != null && bareConstTrue(p.check)) constClauses.push('WITH CHECK');
    if (p.cmd === 'INSERT' && p.check == null) constClauses.push('WITH CHECK (missing — no check is applied)');
    if (p.using == null && p.check == null && p.cmd !== 'INSERT') constClauses.push('USING/WITH CHECK (missing — Postgres defaults to true)');
    if (constClauses.length) {
      const writeCmd = WRITE_CMDS.includes(p.cmd);
      if (writeCmd || anonFacing) {
        red = true;
        add({
          ...base, level: 'red', rule: 'CONST-TRUE', fixRef: p.cmd === 'INSERT' ? 'F4' : (p.cmd === 'SELECT' ? 'F3' : 'F1'),
          title: `Policy "${p.name}" on ${p.table} is constant-true (${constClauses.join(', ')})`,
          impact: writeCmd
            ? 'No ownership check gates this write: any caller in scope can create or modify rows belonging to anyone.'
            : 'The condition restricts nothing: every row of the table is exposed to the policy\'s role scope.',
        });
      } else {
        add({
          ...base, level: 'orange', rule: 'CONST-TRUE-SELECT', fixRef: 'F3',
          title: `Policy "${p.name}" on ${p.table} is a constant-true SELECT for authenticated users`,
          impact: 'Every signed-in user can read every row. That is correct for genuinely public content and a leak for anything else — confirm which this table is.',
        });
      }
    }

    if (!red) {
      if (toPublic) {
        add({
          ...base, level: 'orange', rule: 'TO-PUBLIC', fixRef: 'checklist §2',
          title: `Policy "${p.name}" on ${p.table} applies ${p.roles == null ? 'to PUBLIC by default (no TO clause)' : 'to PUBLIC'}`,
          impact: 'PUBLIC includes anonymous callers. Unless the table is deliberately public, scope the policy to authenticated or a narrower role.',
        });
      } else if (toAnon) {
        add({
          ...base, level: 'orange', rule: 'ANON-ROLE', fixRef: 'checklist §2',
          title: `Policy "${p.name}" on ${p.table} names the anon role`,
          impact: 'The anon role is reachable with the public key shipped in every frontend. Confirm anonymous access to this table is intended.',
        });
      }
      if (p.cmd === 'UPDATE' && p.using != null && p.check == null && !isConstTrue(p.using)) {
        add({
          ...base, level: 'blue', rule: 'UPDATE-NO-CHECK', fixRef: 'checklist §2',
          title: `UPDATE policy "${p.name}" on ${p.table} has no explicit WITH CHECK`,
          impact: 'Postgres falls back to the USING expression for the post-update row. An explicit WITH CHECK documents intent and survives later USING edits.',
        });
      }
    }
  }

  /* ---------- table rules ---------- */
  const policyCount = new Map();
  for (const p of model.policies) policyCount.set(p.table, (policyCount.get(p.table) || 0) + 1);
  for (const t of model.tables.values()) {
    if (t.schema !== 'public' || t.rls === null) continue;
    if (t.rls === false) {
      add({
        level: 'red', rule: 'NO-RLS', fixRef: 'checklist §1',
        table: t.full, policy: null, cmd: null, source: t.source, line: t.line,
        evidence: t.live
          ? `pg_class export: relrowsecurity = false for ${t.full}`
          : `create table ${t.full} (no ENABLE ROW LEVEL SECURITY found)`,
        title: `Table ${t.full} does not have Row Level Security enabled`,
        impact: 'With RLS off, the API roles reach the table under their grants alone — for a typical Supabase project that means the public anon key can read and write it.',
        fixData: { table: t.full },
      });
    } else if ((policyCount.get(t.full) || 0) === 0) {
      add({
        level: 'orange', rule: 'NO-POLICIES', fixRef: 'checklist §1',
        table: t.full, policy: null, cmd: null, source: t.source, line: t.line,
        evidence: t.live
          ? `pg_class export: RLS enabled on ${t.full}; no policies found in any provided input`
          : `RLS enabled on ${t.full}; no CREATE POLICY found`,
        title: `Table ${t.full} has RLS enabled but no policies`,
        impact: 'All API access to this table is denied. Either the table is server-only by design (record that) or its policies were never written — a sign the schema was not reviewed end to end.',
        fixData: { table: t.full },
      });
    }
  }

  /* ---------- grant rules (final state) ---------- */
  const grants = finalGrants(model);
  for (const [table, byRole] of grants) {
    const { schema } = { schema: table.split('.')[0] };
    if (schema !== 'public') continue;
    for (const [role, rec] of byRole) {
      const writes = ['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE'].filter((x) => rec.privs.has(x));
      if (role === 'public' && writes.length) {
        add({
          level: 'orange', rule: 'GRANT-WRITE-PUBLIC', fixRef: 'checklist §3',
          table, policy: null, cmd: null, source: rec.source, line: rec.line,
          evidence: `GRANT ${[...rec.privs].sort().join(', ')} ON ${table} TO PUBLIC`,
          title: `${table} grants write privileges to PUBLIC`,
          impact: 'PUBLIC means every role, including anon. RLS is then the only gate on writes to this table.',
          fixData: { table, role, privs: writes },
        });
      } else if (role === 'anon' && writes.length) {
        add({
          level: 'orange', rule: 'GRANT-WRITE-ANON', fixRef: 'checklist §3',
          table, policy: null, cmd: null, source: rec.source, line: rec.line,
          evidence: `GRANT ${[...rec.privs].sort().join(', ')} ON ${table} TO anon`,
          title: `${table} grants write privileges to anon`,
          impact: 'The anonymous role can write to this table at the privilege layer; only RLS policy text stands between the public anon key and these writes.',
          fixData: { table, role, privs: writes },
        });
      } else if (role === 'public' && rec.privs.has('SELECT')) {
        add({
          level: 'blue', rule: 'GRANT-SELECT-PUBLIC', fixRef: 'checklist §3',
          table, policy: null, cmd: null, source: rec.source, line: rec.line,
          evidence: `GRANT SELECT ON ${table} TO PUBLIC`,
          title: `${table} grants SELECT to PUBLIC`,
          impact: 'Row access then depends entirely on RLS staying enabled with scoped policies. Grant to the specific API roles instead.',
          fixData: { table, role, privs: ['SELECT'] },
        });
      }
    }
  }

  /* ---------- storage buckets ---------- */
  for (const b of model.buckets.values()) {
    if (!b.isPublic) continue;
    const userish = USER_CONTENT_RE.test(b.id);
    add({
      level: userish ? 'red' : 'orange', rule: 'PUBLIC-BUCKET', fixRef: 'F5',
      table: 'storage.buckets', policy: null, cmd: null, source: b.source, line: b.line,
      evidence: `bucket '${b.id}' created with public = true`,
      title: `Storage bucket '${b.id}' is public`,
      impact: 'Files in a public bucket are downloadable by URL whether or not any list call succeeds. If this bucket holds user uploads, anyone with a file path can fetch them.',
      fixData: { bucket: b.id },
    });
  }

  /* ---------- views & functions ---------- */
  for (const v of model.views.values()) {
    if (v.full.split('.')[0] !== 'public') continue;
    if (v.materialized) {
      add({
        level: 'orange', rule: 'MATVIEW-IN-API', fixRef: 'F6',
        table: v.full, policy: null, cmd: null, source: v.source, line: v.line,
        evidence: `create materialized view ${v.full}`,
        title: `Materialized view ${v.full} sits in the exposed public schema`,
        impact: 'Materialized views support neither RLS nor security_invoker. If it holds private data, API roles may read all of it.',
        fixData: { view: v.full },
      });
    } else if (!v.securityInvoker) {
      add({
        level: 'orange', rule: 'VIEW-NO-INVOKER', fixRef: 'F6',
        table: v.full, policy: null, cmd: null, source: v.source, line: v.line,
        evidence: `create view ${v.full} (no security_invoker option)`,
        title: `View ${v.full} does not set security_invoker`,
        impact: 'A plain view executes with its owner\'s privileges and bypasses the RLS policies of the tables underneath it.',
        fixData: { view: v.full },
      });
    }
  }
  for (const f of model.functions.values()) {
    if (f.full.split('.')[0] !== 'public' || !f.definer) continue;
    const defects = [];
    if (!f.searchPathPinned) defects.push('search_path is not pinned');
    if (f.trustsParam) defects.push('it appears to trust a caller-supplied identity parameter');
    if (!f.bodyHasUid) defects.push('it never derives identity from auth.uid()');
    if (!defects.length) continue;
    add({
      level: 'orange', rule: 'DEFINER-FUNCTION', fixRef: 'F6',
      table: f.full, policy: null, cmd: null, source: f.source, line: f.line,
      evidence: oneLine(`create function ${f.full}(${f.args}) security definer`, 200),
      title: `SECURITY DEFINER function ${f.name} needs hardening`,
      impact: 'Definer functions run with the owner\'s privileges and bypass RLS. Here: ' + defects.join('; ') + '.',
      fixData: { func: f.full, args: f.args },
    });
  }

  const order = { red: 0, orange: 1, blue: 2 };
  findings.sort((a, b) =>
    order[a.level] - order[b.level] ||
    String(a.source).localeCompare(String(b.source)) ||
    a.line - b.line ||
    a.rule.localeCompare(b.rule) ||
    String(a.policy || '').localeCompare(String(b.policy || '')));
  return findings;
}

module.exports = { audit };
