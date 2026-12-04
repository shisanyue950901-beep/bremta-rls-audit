'use strict';
/*
 * fix.js — findings → fix.sql.
 *
 * Patterns follow the kit's fix library (F1–F6), parameterized with
 * the actual table / policy names found. Policy-level red findings on
 * the same policy are merged into ONE drop-and-recreate block built
 * from the original expressions with the wide-open branches removed,
 * so blocks never fight each other. Orange role findings and all blue
 * findings are emitted as commented suggestions only. Every block is
 * review-before-you-apply: a generated fix is a draft, and it counts
 * as done only after the re-audit and the retest pass.
 */

const { cleanExpr, isConstTrue, hasOrTrue, hasNullUidBranch } = require('./expr');

const HEADER = `-- Bremta RLS Audit — generated fix migration
-- Review every block before applying. Expressions are reproduced from
-- the parsed input; ownership predicates marked TODO must be adapted
-- to your schema. Blocks are ordered so that enables and drops
-- precede the creates that depend on them. After applying, re-run the
-- audit and the two-user retest (retest.md) — an untested fix is a
-- claim, not a result.
`;

function q(name) { return '"' + String(name).replace(/"/g, '""') + '"'; }

function ownerTODO(table) {
  return `-- TODO: replace the ownership predicate with your schema's owner column
-- or a parent-table EXISTS check, e.g.:
--   exists (select 1 from public.<parent> p where p.id = ${table}.<parent_id> and p.user_id = auth.uid())`;
}

/* Build the drop+recreate block for one policy from its original text. */
function rebuildBlock(f, group) {
  const d = f.fixData;
  const refs = [...new Set(group.map((g) => g.fixRef))].join(', ');
  const levels = [...new Set(group.map((g) => g.level.toUpperCase()))].join('/');
  const lines = [];
  lines.push(`-- [${levels}] ${group.map((g) => g.rule).join(', ')} (${refs}) — policy ${q(d.policyName)} on ${d.table} (${f.source}:${f.line})`);

  let newUsing = cleanExpr(d.using);
  let newCheck = null;
  if (d.check != null) {
    newCheck = (isConstTrue(d.check) || hasOrTrue(d.check) || hasNullUidBranch(d.check))
      ? (cleanExpr(d.check) || newUsing)
      : d.check.replace(/\s+/g, ' ').trim();
  }
  const needUsing = ['SELECT', 'UPDATE', 'DELETE', 'ALL'].includes(d.cmd);
  const needCheck = ['INSERT', 'UPDATE', 'ALL'].includes(d.cmd);
  let usedTODO = false;
  if (needUsing && newUsing == null) { newUsing = 'auth.uid() = user_id'; usedTODO = true; }
  if (needCheck && newCheck == null) { newCheck = newUsing || 'auth.uid() = user_id'; if (newUsing == null) usedTODO = true; }

  lines.push(`drop policy ${q(d.policyName)} on ${d.table};`);
  lines.push('');
  lines.push(`create policy ${q(d.policyName)} on ${d.table}`);
  lines.push(`  for ${d.cmd.toLowerCase()} to authenticated`);
  if (needUsing) lines.push(`  using (${newUsing})`);
  if (needCheck) lines.push(`  with check (${newCheck})`);
  lines[lines.length - 1] += ';';
  if (usedTODO) lines.push(ownerTODO(d.table));
  if (/payment/i.test(d.table) && d.cmd === 'INSERT') {
    lines.push(`-- Per F4: if payment rows are written by a webhook / service role instead,
-- prefer revoking the insert path entirely:
-- revoke insert on ${d.table} from anon, authenticated;`);
  }
  if (group.some((g) => g.rule === 'NULL-UID-BRANCH')) {
    lines.push(`-- Per F2: if a guest flow (e.g. order tracking without an account) was
-- relying on the anonymous branch, serve it with a token-scoped RPC that
-- returns exactly one row for an unguessable token — never with a
-- table-wide anonymous policy.`);
  }
  return { key: `policy|${d.table}|${d.policyName}`, text: lines.join('\n') };
}

function commentBlock(header, bodyLines) {
  return [header, ...bodyLines.map((l) => (l ? '-- ' + l : '--'))].join('\n');
}

function generateFix(findings) {
  const blocks = [];
  const rebuilt = new Set();

  /* merged policy rebuilds (red expression findings) */
  const groups = new Map();
  for (const f of findings) {
    if (['OR-TRUE', 'NULL-UID-BRANCH', 'CONST-TRUE'].includes(f.rule) && f.policy) {
      const k = f.table + '|' + f.policy;
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(f);
    }
  }
  for (const group of groups.values()) {
    const b = rebuildBlock(group[0], group);
    blocks.push(b);
    group.forEach((g) => rebuilt.add(g));
  }

  for (const f of findings) {
    if (rebuilt.has(f)) continue;
    const loc = `(${f.source}:${f.line})`;
    switch (f.rule) {
      case 'NO-RLS':
        blocks.push({
          key: `table|${f.table}|`,
          text: [
            `-- [RED] NO-RLS (${f.fixRef}) — table ${f.table} ${loc}`,
            `alter table ${f.table} enable row level security;`,
            `-- With RLS on and no policies, API roles get no access. Add scoped`,
            `-- policies before shipping, for example:`,
            `-- create policy ${q(f.table.split('.')[1] + '_select_own')} on ${f.table}`,
            `--   for select to authenticated using (auth.uid() = user_id);`,
          ].join('\n'),
        });
        break;
      case 'NO-POLICIES':
        blocks.push({
          key: `table|${f.table}|`,
          text: commentBlock(`-- [ORANGE] NO-POLICIES (${f.fixRef}) — table ${f.table} ${loc}`, [
            'RLS is on with zero policies: all API access is denied. If this table',
            'is server-only by design, record that decision next to the migration.',
            'Otherwise add scoped policies, for example:',
            `  create policy ${q(f.table.split('.')[1] + '_select_own')} on ${f.table}`,
            '    for select to authenticated using (auth.uid() = user_id);',
          ]),
        });
        break;
      case 'CONST-TRUE-SELECT':
      case 'TO-PUBLIC':
      case 'ANON-ROLE': {
        if (!f.policy) break;
        const d = f.fixData;
        blocks.push({
          key: `suggest|${f.table}|${f.policy}`,
          text: commentBlock(`-- [${f.level.toUpperCase()}] ${f.rule} (${f.fixRef}) — policy ${q(f.policy)} on ${f.table} ${loc}`, [
            'Confirm the intent first. If this access is not deliberately public,',
            'rescope the policy to authenticated callers:',
            `  drop policy ${q(f.policy)} on ${f.table};`,
            `  create policy ${q(f.policy)} on ${f.table} for ${String(d.cmd || 'all').toLowerCase()} to authenticated`,
            d.using != null ? `    using (${d.using.replace(/\s+/g, ' ').trim()})` : null,
            d.check != null ? `    with check (${d.check.replace(/\s+/g, ' ').trim()});` : (d.using != null ? '    ;' : null),
          ].filter((l) => l !== null)),
        });
        break;
      }
      case 'UPDATE-NO-CHECK': {
        const d = f.fixData;
        blocks.push({
          key: `suggest|${f.table}|${f.policy}`,
          text: commentBlock(`-- [BLUE] UPDATE-NO-CHECK (${f.fixRef}) — policy ${q(f.policy)} on ${f.table} ${loc}`, [
            'Add an explicit WITH CHECK mirroring the USING condition:',
            `  drop policy ${q(f.policy)} on ${f.table};`,
            `  create policy ${q(f.policy)} on ${f.table} for update to authenticated`,
            `    using (${(d.using || '').replace(/\s+/g, ' ').trim()})`,
            `    with check (${(d.using || '').replace(/\s+/g, ' ').trim()});`,
          ]),
        });
        break;
      }
      case 'GRANT-WRITE-PUBLIC':
      case 'GRANT-WRITE-ANON':
        blocks.push({
          key: `grant|${f.table}|${f.fixData.role}`,
          text: [
            `-- [ORANGE] ${f.rule} (${f.fixRef}) — ${f.table} ${loc}`,
            `revoke ${f.fixData.privs.join(', ').toLowerCase()} on ${f.table} from ${f.fixData.role};`,
          ].join('\n'),
        });
        break;
      case 'GRANT-SELECT-PUBLIC':
        blocks.push({
          key: `grant|${f.table}|public`,
          text: commentBlock(`-- [BLUE] GRANT-SELECT-PUBLIC (${f.fixRef}) — ${f.table} ${loc}`, [
            `revoke select on ${f.table} from public;`,
            `grant select on ${f.table} to anon, authenticated;`,
          ]),
        });
        break;
      case 'PUBLIC-BUCKET':
        blocks.push({
          key: `bucket|${f.fixData.bucket}`,
          text: [
            `-- [${f.level.toUpperCase()}] PUBLIC-BUCKET (${f.fixRef}) — bucket '${f.fixData.bucket}' ${loc}`,
            `update storage.buckets set public = false where id = '${f.fixData.bucket}';`,
            `-- Then scope storage.objects policies by owner folder, e.g.:`,
            `--   using (bucket_id = '${f.fixData.bucket}' and (storage.foldername(name))[1] = auth.uid()::text)`,
            `-- and serve downloads through signed URLs.`,
          ].join('\n'),
        });
        break;
      case 'VIEW-NO-INVOKER':
        blocks.push({
          key: `view|${f.fixData.view}`,
          text: [
            `-- [ORANGE] VIEW-NO-INVOKER (${f.fixRef}) — view ${f.fixData.view} ${loc}`,
            `revoke all on ${f.fixData.view} from public, anon;`,
            `grant select on ${f.fixData.view} to authenticated;`,
            `-- On PostgreSQL 15+, also recreate the view with`,
            `--   with (security_invoker = true)`,
            `-- so it evaluates the underlying tables' RLS policies as the caller.`,
          ].join('\n'),
        });
        break;
      case 'MATVIEW-IN-API':
        blocks.push({
          key: `view|${f.fixData.view}`,
          text: commentBlock(`-- [ORANGE] MATVIEW-IN-API (${f.fixRef}) — ${f.fixData.view} ${loc}`, [
            'Materialized views cannot use RLS or security_invoker. Move it to a',
            'non-exposed schema and revoke API-role access:',
            `  revoke all on ${f.fixData.view} from public, anon, authenticated;`,
          ]),
        });
        break;
      case 'DEFINER-FUNCTION':
        blocks.push({
          key: `func|${f.fixData.func}`,
          text: commentBlock(`-- [ORANGE] DEFINER-FUNCTION (${f.fixRef}) — ${f.fixData.func} ${loc}`, [
            'Prefer SECURITY INVOKER. When elevation is truly required, pin the',
            'search path, schema-qualify every object, derive identity from',
            'auth.uid() (never from a parameter), and revoke default execute:',
            `  alter function ${f.fixData.func}(${f.fixData.args}) set search_path = '';`,
            `  revoke execute on function ${f.fixData.func}(${f.fixData.args}) from public, anon, authenticated;`,
            `  grant execute on function ${f.fixData.func}(${f.fixData.args}) to authenticated;`,
            'Note: ALTER FUNCTION takes argument TYPES only — strip parameter',
            'names and defaults from the signature above before running it.',
          ]),
        });
        break;
      default:
        break;
    }
  }

  blocks.sort((a, b) => a.key.localeCompare(b.key));
  if (!blocks.length) return HEADER + '\n-- No fixes generated: this rule set found no issues in the input provided.\n';
  return HEADER + '\n' + blocks.map((b) => b.text).join('\n\n') + '\n';
}

module.exports = { generateFix };
