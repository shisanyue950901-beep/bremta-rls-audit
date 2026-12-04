'use strict';
/*
 * report.js — findings → report.md.
 * Deterministic by construction: no timestamps, stable sort, so the
 * same input always produces byte-identical output.
 */

const LIMITS = `## Scope and limits

This is a static analysis of the input provided (migration files and/or
a pg_policies export). It does not connect to a live database. It
cannot see: dashboard edits that never landed in a migration, grants
or policies created outside the input, application-side authorization
bugs, or whether a scoped policy's predicate matches the business's
real ownership model. The live database is the truth — reconcile this
report against a fresh pg_policies export, and verify every fix with
the two-user retest in retest.md.`;

function generateReport(findings, model, inputs) {
  const counts = { red: 0, orange: 0, blue: 0 };
  for (const f of findings) counts[f.level]++;
  const lines = [];
  lines.push('# Bremta RLS Audit — Report');
  lines.push('');
  lines.push('Inputs:');
  for (const i of inputs) lines.push(`- ${i.label} (${i.kind})`);
  lines.push('');
  lines.push(`Tables seen: ${model.tables.size} · Policies seen: ${model.policies.length} · Buckets seen: ${model.buckets.size} · Views seen: ${model.views.size} · Functions seen: ${model.functions.size}`);
  lines.push('');
  lines.push(`Findings: RED ${counts.red} · ORANGE ${counts.orange} · BLUE ${counts.blue}`);
  lines.push('');
  lines.push('RED = the pattern is wide open on its face. ORANGE = dangerous shape, a human must confirm intent. BLUE = hardening.');
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (!findings.length) {
    lines.push('No findings: this rule set found no issues in the input provided. That is a statement about these rules and this input — not a verdict on the project as a whole. See "Scope and limits" below.');
  }
  for (const f of findings) {
    const subject = f.policy ? `${f.table} · policy "${f.policy}"${f.cmd ? ' (FOR ' + f.cmd + ')' : ''}` : f.table;
    lines.push(`### [${f.level.toUpperCase()}] ${f.rule} — ${subject}`);
    lines.push('');
    lines.push(`- Location: ${f.source}:${f.line}`);
    lines.push(`- Evidence: \`${f.evidence}\``);
    lines.push(`- Impact: ${f.impact}`);
    lines.push(`- Fix: ${f.fixRef} — see fix.sql`);
    lines.push('');
  }
  lines.push(LIMITS);
  lines.push('');
  lines.push('## Next steps');
  lines.push('');
  lines.push('- Free browser self-check (nothing leaves your machine): https://shisanyue950901-beep.github.io/security-checkup/selfcheck.html');
  lines.push('- Human review of the full schema, with fixes verified live: the USD 99 Quick Check at https://shisanyue950901-beep.github.io/security-checkup/deal-ready/');
  lines.push('');
  return lines.join('\n');
}

module.exports = { generateReport };
