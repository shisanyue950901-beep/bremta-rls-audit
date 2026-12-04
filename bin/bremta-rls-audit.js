#!/usr/bin/env node
'use strict';
/*
 * bremta-rls-audit — offline RLS audit for Supabase / Postgres.
 *
 * Usage:
 *   bremta-rls-audit <input> [more inputs...] [--out <dir>]
 *
 * Inputs: a .sql migration file, a directory of migrations (walked
 * recursively, .sql/.csv/.json in sorted order), a pg_policies
 * export (.csv / .json), or a pg_class state export (.csv / .json,
 * detected by its relname/relrowsecurity columns). Outputs
 * report.md, fix.sql and retest.md.
 * Exit code: 1 when any RED finding is present, otherwise 0.
 * Nothing is uploaded anywhere; all analysis is local and static.
 */

const fs = require('fs');
const path = require('path');
const { emptyModel, mergeInto } = require('../src/model');
const { parseSql } = require('../src/parse-sql');
const { parsePolicies } = require('../src/parse-policies');
const { parsePgClass, looksLikePgClass } = require('../src/parse-pgclass');
const { audit } = require('../src/rules');
const { generateReport } = require('../src/report');
const { generateFix } = require('../src/fix');
const { generateRetest } = require('../src/retest');

function usage() {
  console.error('Usage: bremta-rls-audit <input> [more inputs...] [--out <dir>]');
  console.error('Inputs: .sql migration file | directory of migrations | pg_policies export (.csv/.json) | pg_class export (.csv/.json)');
}

function collectFiles(input) {
  const st = fs.statSync(input);
  if (st.isFile()) return [{ file: input, label: path.basename(input) }];
  const out = [];
  const walk = (dir) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (/\.(sql|csv|json)$/i.test(e.name)) out.push({ file: full, label: path.relative(input, full).split(path.sep).join('/') });
    }
  };
  walk(input);
  return out;
}

function main(argv) {
  const args = argv.slice(2);
  let outDir = 'bremta-audit-out';
  const inputs = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') { outDir = args[++i]; }
    else if (args[i] === '--help' || args[i] === '-h') { usage(); return 0; }
    else inputs.push(args[i]);
  }
  if (!inputs.length || !outDir) { usage(); return 2; }

  const model = emptyModel();
  const inputDesc = [];
  for (const input of inputs) {
    let files;
    try { files = collectFiles(input); } catch (e) {
      console.error(`Cannot read input: ${input} (${e.message})`);
      return 2;
    }
    if (!files.length) { console.error(`No .sql/.csv/.json files found under: ${input}`); return 2; }
    for (const { file, label } of files) {
      const text = fs.readFileSync(file, 'utf8');
      const ext = path.extname(file).toLowerCase();
      let frag, kind;
      if (ext === '.sql') { frag = parseSql(text, label); kind = 'migration SQL'; }
      else if (ext === '.csv') {
        if (looksLikePgClass(text, 'csv')) { frag = parsePgClass(text, label, 'csv'); kind = 'pg_class CSV export'; }
        else { frag = parsePolicies(text, label, 'csv'); kind = 'pg_policies CSV export'; }
      } else {
        if (looksLikePgClass(text, 'json')) { frag = parsePgClass(text, label, 'json'); kind = 'pg_class JSON export'; }
        else { frag = parsePolicies(text, label, 'json'); kind = 'pg_policies JSON export'; }
      }
      mergeInto(model, frag);
      inputDesc.push({ label, kind });
    }
  }

  const findings = audit(model);
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'report.md'), generateReport(findings, model, inputDesc));
  fs.writeFileSync(path.join(outDir, 'fix.sql'), generateFix(findings));
  fs.writeFileSync(path.join(outDir, 'retest.md'), generateRetest(findings));

  const counts = { red: 0, orange: 0, blue: 0 };
  for (const f of findings) counts[f.level]++;
  console.log(`Bremta RLS Audit — ${model.tables.size} tables, ${model.policies.length} policies`);
  console.log(`Findings: RED ${counts.red} · ORANGE ${counts.orange} · BLUE ${counts.blue}`);
  for (const f of findings.filter((x) => x.level === 'red').slice(0, 10)) {
    console.log(`  [RED] ${f.rule} — ${f.table}${f.policy ? ' · "' + f.policy + '"' : ''} (${f.source}:${f.line})`);
  }
  if (counts.red > 10) console.log(`  … and ${counts.red - 10} more RED findings (see report.md)`);
  console.log(`Wrote report.md, fix.sql, retest.md to ${outDir}/`);
  return counts.red ? 1 : 0;
}

process.exit(main(process.argv));
