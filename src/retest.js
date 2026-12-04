'use strict';
/*
 * retest.js — findings → retest.md: the two-user A/B verification
 * checklist, generated per affected table and per finding, following
 * the kit's pre-launch verification runbook. A fix that was never
 * re-tested is a claim, not a result.
 */

const FLOW_HINTS = {
  F1: 'staff can still update rows inside their own tenant, and only there',
  F2: 'the guest flow (e.g. tracking one order by its token) still returns exactly that one row',
  F3: 'owners still read their own rows and their line items',
  F4: 'customers can still create their own rows; a row carrying someone else\'s owner id is rejected',
  F5: 'owners can still upload and download their own files; signed URLs still work',
  F6: 'legitimate callers still get their own totals; another user\'s id returns nothing',
};

function generateRetest(findings) {
  const lines = [];
  lines.push('# Two-user retest checklist');
  lines.push('');
  lines.push('Generated from the audit findings. Work it after applying fix.sql.');
  lines.push('Only ever test apps you own or are authorized to test, and only');
  lines.push('ever delete disposable accounts you created for the test.');
  lines.push('');
  lines.push('## Setup');
  lines.push('');
  lines.push('- [ ] Export the live policy inventory (schemaname, tablename, policyname, roles, cmd, qual, with_check from pg_policies) and save it, dated, as the after snapshot.');
  lines.push('- [ ] Create two disposable users, A and B. Seed one row each (an order, a document) owned by A and B respectively.');
  lines.push('- [ ] Prepare three callers: the bare anon key (anonymous), A\'s JWT, B\'s JWT.');
  lines.push('');

  const tables = [...new Set(findings
    .filter((f) => f.rule !== 'DEFINER-FUNCTION') // functions are re-checked per-finding below, not via the row matrix
    .map((f) => f.table).filter((t) => t && t !== 'storage.buckets'))].sort();
  lines.push('## Live matrix — per affected table');
  lines.push('');
  if (!tables.length) lines.push('No table-level checks generated: this rule set found no issues in the input provided.');
  for (const t of tables) {
    const short = t.split('.')[1] || t;
    lines.push(`### ${t}`);
    lines.push('');
    lines.push(`- [ ] Anonymous: GET /rest/v1/${short} → \`[]\` or 401/403 — never real rows`);
    lines.push(`- [ ] User A: read A's own row in ${short} by id → A's row only`);
    lines.push(`- [ ] User A: read B's row in ${short} by id → \`[]\` / 404 — B's data invisible`);
    lines.push(`- [ ] User A: POST to ${short} with the owner field set to B → rejected (policy violation)`);
    lines.push(`- [ ] User A: PATCH B's row in ${short} (e.g. change its owner/tenant fields) → rejected; row unchanged`);
    lines.push('');
  }

  lines.push('## Per-finding re-checks');
  lines.push('');
  const checkable = findings.filter((f) => f.level === 'red' || f.level === 'orange');
  if (!checkable.length) lines.push('No red or orange findings to re-check.');
  for (const f of checkable) {
    const subject = f.policy ? `policy "${f.policy}" on ${f.table}` : f.table;
    const flow = FLOW_HINTS[f.fixRef] || 'the legitimate flow the policy was serving still works';
    lines.push(`- [ ] [${f.level.toUpperCase()}] ${f.rule} — ${subject}: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: ${flow}.`);
  }
  lines.push('');
  lines.push('## Sign-off');
  lines.push('');
  lines.push('| Field | Entry |');
  lines.push('|---|---|');
  lines.push('| Project / date / verifier | |');
  lines.push('| After snapshot saved (location) | |');
  lines.push('| Matrix deviations | |');
  lines.push('| Flagged items re-checked | / total flagged |');
  lines.push('| Open exceptions (with written justification) | |');
  lines.push('');
  lines.push('Limits: this checklist verifies configuration, policies, and the tested request paths. It does not prove the absence of business-logic flaws, and it covers the evidence examined on the date above — re-run it after any schema, policy, or auth change.');
  lines.push('');
  return lines.join('\n');
}

module.exports = { generateRetest };
