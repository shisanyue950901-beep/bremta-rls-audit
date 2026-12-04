# bremta-rls-audit

An offline command-line auditor for Supabase / Postgres Row Level
Security. Point it at your migration files (or a `pg_policies`
export); it builds a table → RLS → policy model, flags the patterns
that leave tables wide open, and generates a parameterized fix
migration plus a two-user retest checklist.

It runs entirely on your machine. Nothing is uploaded, no database
connection is made, and there are no runtime dependencies.

## Why

The failure mode this catches is the one that keeps showing up in
AI-built Next.js + Supabase apps: RLS is "on", the dashboard badge is
green — and a policy somewhere says `USING (true)`, or a real check
has `OR true` stapled to it, or an `OR (auth.uid() IS NULL)` branch
hands the whole table to anyone holding the public anon key. In an
audit of 145 public AI-built projects, 16 had their databases open in
exactly these ways.

## Install & run

Requires Node ≥ 18.

```sh
# from a clone of this repo — no install step, no dependencies
node bin/bremta-rls-audit.js <input> [more inputs...] [--out <dir>]
```

Inputs:

- a single `.sql` migration file;
- a directory — walked recursively, `.sql` / `.csv` / `.json` files
  in sorted order;
- a `pg_policies` export (`.csv` or `.json`), e.g. the output of:

```sql
select schemaname, tablename, policyname, roles, cmd, qual, with_check
from pg_policies
where schemaname in ('public', 'storage')
order by tablename, cmd, policyname;
```

- a `pg_class` state export (`.csv` or `.json`, detected by its
  `relname` / `relrowsecurity` columns) — this is the input that
  carries each table's live RLS-enabled state:

```sql
select n.nspname as schemaname, c.relname,
       c.relrowsecurity, c.relforcerowsecurity
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p')
  and n.nspname = 'public'
order by c.relname;
```

Multiple inputs merge in order, so migrations and live exports can
be audited together. When a `pg_class` export is among the inputs,
its per-table RLS state is treated as the live truth and wins over
whatever the migrations claim, in either input order — that is the
reconciliation this tool is built for: migrations say what should be,
`pg_class` says what is. A `pg_policies` export alone carries no
RLS-enabled state, so pair it with a `pg_class` export if you want
the table-coverage rules (no-RLS, no-policies) to speak.

Exit code: `1` when any RED finding is present, `0` otherwise, `2`
on usage/IO errors — so it can gate CI.

## Outputs (default: `bremta-audit-out/`)

| File | Contents |
|---|---|
| `report.md` | Every finding with file/line, the evidence text, a one-line impact, and the fix pattern it maps to. |
| `fix.sql` | A draft fix migration: drop-and-recreate blocks built from your own policy expressions with the wide-open branches removed (F1/F2 shapes), owner-scoped rewrites where no condition survived (F3/F4), bucket privatization (F5), view/function lockdown (F6), grant revokes. Orange role findings and all blue findings are commented suggestions, never silent edits. Review every block before applying. |
| `retest.md` | A two-user A/B verification checklist generated from the findings: the live request matrix per affected table, a per-finding re-check loop (including the OR-combination trap — a second permissive policy can hold the hole open), and a sign-off table. |

Outputs are deterministic: same input, byte-identical files.

## Sample output

A full run against a deliberately flawed practice schema (8 planted
holes: a table with no RLS, an `OR (auth.uid() IS NULL)` bypass
branch, `OR true` staff policies, anyone-can-read policies, a public
storage bucket, and more) is checked in under
[examples/sample-run/](examples/sample-run/):

- [report.md](examples/sample-run/report.md) — 9 red, 3 orange findings, each with file/line and evidence.
- [fix.sql](examples/sample-run/fix.sql) — the generated fix migration for that schema.
- [retest.md](examples/sample-run/retest.md) — the two-user retest checklist generated from those findings.

## Rules

**RED — wide open on its face**

| Rule | Pattern |
|---|---|
| `NO-RLS` | Table in `public` without `ENABLE ROW LEVEL SECURITY` |
| `CONST-TRUE` | `USING (true)` / `WITH CHECK (true)` (or a missing condition, which Postgres treats as true) on a write command, or facing `public`/`anon` |
| `OR-TRUE` | A real condition with `OR true` appended — the check is dead code |
| `NULL-UID-BRANCH` | An `OR (auth.uid() IS NULL)` branch — anonymous callers pass whenever nobody is signed in |
| `PUBLIC-BUCKET` | A storage bucket with `public = true` whose name indicates user content |

**ORANGE — dangerous shape; a human must confirm intent**

| Rule | Pattern |
|---|---|
| `CONST-TRUE-SELECT` | Constant-true SELECT scoped to `authenticated` (fine for public content, a leak otherwise) |
| `TO-PUBLIC` | Policy applies to `PUBLIC` — explicitly, or by default when the `TO` clause is missing |
| `ANON-ROLE` | Policy names the `anon` role |
| `NO-POLICIES` | RLS enabled but zero policies (all API access denied — server-only by design, or never finished) |
| `GRANT-WRITE-PUBLIC` / `GRANT-WRITE-ANON` | Write privileges granted to `PUBLIC` or `anon` |
| `PUBLIC-BUCKET` | Public bucket whose contents are unclear |
| `VIEW-NO-INVOKER` | View in `public` without `security_invoker = true` — it runs as its owner and bypasses RLS |
| `MATVIEW-IN-API` | Materialized view in `public` (supports neither RLS nor `security_invoker`) |
| `DEFINER-FUNCTION` | `SECURITY DEFINER` function with an unpinned `search_path`, a caller-supplied identity parameter, or no `auth.uid()` identity check |

**BLUE — hardening**

| Rule | Pattern |
|---|---|
| `UPDATE-NO-CHECK` | UPDATE policy with no explicit `WITH CHECK` |
| `GRANT-SELECT-PUBLIC` | `SELECT` granted to `PUBLIC` instead of the specific API roles |

Policies granted only to `service_role` are not flagged: that role
bypasses RLS by design, so such a policy is inert.

## Honest limits

Static analysis sees the input, not your production database:

- **Dashboard edits are invisible** unless you feed in a fresh
  `pg_policies` export. The live database is the truth; reconcile.
- A `pg_policies` export alone carries no RLS-enabled state, so
  table-coverage rules stay silent for export-only runs; adding a
  `pg_class` export (above) restores them, with the live state
  winning over migration claims.
- Grants are evaluated per input set, in order; `GRANT ... ON ALL
  TABLES IN SCHEMA` and column-level grants are not modeled.
- The parser covers the DDL shapes migrations actually use
  (CREATE/ALTER/DROP TABLE & POLICY, GRANT/REVOKE, buckets, views,
  functions). Exotic generated DDL may parse partially — a finding's
  absence is never proof of anything.
- A scoped policy can still be wrong for your business (the wrong
  owner column is still the wrong owner column). Only the two-user
  retest against the live API settles behavior.
- This tool never concludes that a project is "safe" or "secure".
  Zero findings reads, in full: *this rule set found no issues in
  the input provided.*

## Where this fits — three steps

1. **Free rules for your AI builder** — the Vibe Security Rules skill
   pack keeps these patterns out of generated code in the first place.
2. **This tool / the free browser self-check** — the same checks as a
   one-off scan, in your browser with nothing leaving your machine:
   https://shisanyue950901-beep.github.io/security-checkup/selfcheck.html?utm_source=github&utm_medium=readme&utm_campaign=rls_audit_tool
3. **A human audit when money is on the line** — the USD 99 Quick
   Check: full-schema sweep, live-configuration verification, fixes
   that keep your business flow working, and one post-fix re-check:
   https://shisanyue950901-beep.github.io/security-checkup/deal-ready/?utm_source=github&utm_medium=readme&utm_campaign=rls_audit_tool

By Bremta — "All laid out."
