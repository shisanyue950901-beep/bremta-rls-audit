#!/usr/bin/env node
/*
 * Acceptance gates for bremta-rls-audit:
 *   1. Sample exercise — every planted flaw A–H covered; the one
 *      legitimate policy is not flagged.
 *   2. CafeOS fixture — all three verified patterns report RED.
 *   3. Clean schema — zero RED findings.
 *   4. Determinism — same input twice, byte-identical outputs.
 */
import { createRequire } from 'module';
import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const require = createRequire(import.meta.url);
const root = path.dirname(fileURLToPath(import.meta.url)) + '/..';
const { emptyModel, mergeInto } = require(root + '/src/model');
const { parseSql } = require(root + '/src/parse-sql');
const { audit } = require(root + '/src/rules');

const KIT = root + '/../agensi_paid_pack/vibe-security-auditors-kit/references';
let failures = 0;
function check(name, ok, detail) {
  console.log((ok ? 'PASS' : 'FAIL') + '  ' + name + (detail ? ' — ' + detail : ''));
  if (!ok) failures++;
}
function auditFile(file) {
  const model = emptyModel();
  mergeInto(model, parseSql(fs.readFileSync(file, 'utf8'), path.basename(file)));
  return audit(model);
}
const has = (fs_, rule, policy, table) => fs_.some((f) =>
  f.rule === rule && (policy === undefined || f.policy === policy) && (table === undefined || f.table === table));
const red = (fs_, rule, policy, table) => fs_.some((f) =>
  f.level === 'red' && f.rule === rule && (policy === undefined || f.policy === policy) && (table === undefined || f.table === table));

/* ---- Gate 1: sample exercise ---- */
const sample = auditFile(KIT + '/sample-flawed-schema.sql');
check('1A RLS-off table flagged', red(sample, 'NO-RLS', null, 'public.internal_notes'));
check('1B null-uid branch flagged', red(sample, 'NULL-UID-BRANCH', 'orders_select_authorized'));
check('1C OR true update flagged', red(sample, 'OR-TRUE', 'orders_update_staff'));
check('1D using(true) select flagged', red(sample, 'CONST-TRUE', 'order_items_select_anyone'));
check('1E OR true payments select flagged', red(sample, 'OR-TRUE', 'payments_select_staff'));
check('1F insert-anyone flagged (orders)', red(sample, 'CONST-TRUE', 'orders_insert_anyone'));
check('1F insert-anyone flagged (payments)', red(sample, 'CONST-TRUE', 'payments_insert_staff'));
check('1G public bucket flagged', has(sample, 'PUBLIC-BUCKET'));
check('1H view without security_invoker flagged', has(sample, 'VIEW-NO-INVOKER', undefined, 'public.order_totals'));
check('1H definer function flagged', has(sample, 'DEFINER-FUNCTION', undefined, 'public.order_total_for'));
check('1 legit policy not flagged', !sample.some((f) => f.policy === 'order_items_insert_scoped'));
check('1 helper function not flagged', !sample.some((f) => f.table === 'public.is_tenant_member'));

/* ---- Gate 2: CafeOS patterns ---- */
const cafeos = auditFile(root + '/tests/fixtures/cafeos-patterns.sql');
check('2 pattern 1 (null-uid) RED', red(cafeos, 'NULL-UID-BRANCH', 'orders_select_authorized'));
check('2 pattern 2 (OR true) RED', red(cafeos, 'OR-TRUE', 'orders_update_staff'));
check('2 pattern 2 (WITH CHECK true) RED', red(cafeos, 'CONST-TRUE', 'orders_update_staff'));
check('2 pattern 3 (using true) RED', red(cafeos, 'CONST-TRUE', 'order_items_select_anyone'));

/* ---- Gate 3: clean schema ---- */
const clean = auditFile(root + '/tests/fixtures/clean-schema.sql');
check('3 clean schema has zero RED', clean.filter((f) => f.level === 'red').length === 0,
  'findings: ' + clean.map((f) => f.level + ':' + f.rule).join(', '));

/* ---- Gate 4: determinism (through the real CLI) ---- */
const tmp = root + '/tests/.tmp';
fs.rmSync(tmp, { recursive: true, force: true });
const bin = root + '/bin/bremta-rls-audit.js';
const samplePath = KIT + '/sample-flawed-schema.sql';
for (const d of ['run1', 'run2']) {
  try {
    execFileSync(process.execPath, [bin, samplePath, '--out', tmp + '/' + d], { stdio: 'pipe' });
  } catch (e) { /* exit 1 expected: the sample has RED findings */ }
}
for (const f of ['report.md', 'fix.sql', 'retest.md']) {
  const a = fs.readFileSync(tmp + '/run1/' + f);
  const b = fs.readFileSync(tmp + '/run2/' + f);
  check('4 byte-identical ' + f, a.equals(b), a.length + ' bytes');
}
fs.rmSync(tmp, { recursive: true, force: true });

console.log(failures ? `\n${failures} check(s) FAILED` : '\nAll gates passed');
process.exit(failures ? 1 : 0);
