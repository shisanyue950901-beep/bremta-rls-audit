# bremta-rls-audit — build progress

Offline CLI that audits Supabase / Postgres Row Level Security from
migration SQL files or a `pg_policies` export, and emits a findings
report, a parameterized fix migration, and a two-user retest checklist.

## Plan

- [x] Read source material (audit checklist, fix library F1–F6,
      verification runbook, sample exercise + answer key, existing
      self-check scan engines)
- [x] `src/lexer.js` — SQL lexer (comments/strings/dollar-quotes),
      line index, expression helpers (ported approach, own code)
- [x] `src/parse-sql.js` — migrations → model (tables, RLS state,
      policies, grants, buckets, views, functions)
- [x] `src/parse-policies.js` — pg_policies CSV / JSON → model
- [x] `src/rules.js` — model → findings (red / orange / blue)
- [x] `src/fix.js` — findings → fix.sql (F1–F6 patterns, parameterized)
- [x] `src/report.js` — findings → report.md; `src/retest.js` → retest.md
- [x] `bin/bremta-rls-audit.js` — CLI (file / dir / export inputs, --out)
- [x] Fixtures: CafeOS patterns (3 reds), clean schema (0 reds)
- [x] `tests/run-tests.mjs` — the four acceptance gates
- [x] README.md (usage, inputs, outputs, rule list, honest limits,
      funnel links)
- [x] Hygiene sweep: no internal names anywhere; no "safe/secure"
      conclusion wording in outputs

## Acceptance gates

1. [ ] Sample exercise: every planted flaw A–H in
       `sample-exercise.md` is covered by a finding; the legitimate
       policy `order_items_insert_scoped` is NOT flagged.
2. [ ] CafeOS fixture: all three verified patterns report RED
       (null-uid branch; `OR true` + `WITH CHECK (true)` update to
       public; `USING (true)` select to public).
3. [ ] Clean schema fixture: zero RED findings.
4. [ ] Determinism: same input twice → byte-identical report.md.

## Notes

- Node: ~/workspace/tools/node22/bin/node (v22.21.1). Zero runtime deps.
- Outputs never carry timestamps (gate 4 depends on it).
- Report wording rule: never claim an input is "safe" / "secure";
  zero findings reads "this rule set found no issues".
