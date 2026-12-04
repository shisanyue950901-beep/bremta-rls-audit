# Bremta RLS Audit — Report

Inputs:
- sample-flawed-schema.sql (migration SQL)

Tables seen: 5 · Policies seen: 7 · Buckets seen: 1 · Views seen: 1 · Functions seen: 2

Findings: RED 9 · ORANGE 3 · BLUE 0

RED = the pattern is wide open on its face. ORANGE = dangerous shape, a human must confirm intent. BLUE = hardening.

## Findings

### [RED] NO-RLS — public.internal_notes

- Location: sample-flawed-schema.sql:42
- Evidence: `create table public.internal_notes (no ENABLE ROW LEVEL SECURITY found)`
- Impact: With RLS off, the API roles reach the table under their grants alone — for a typical Supabase project that means the public anon key can read and write it.
- Fix: checklist §1 — see fix.sql

### [RED] NULL-UID-BRANCH — public.orders · policy "orders_select_authorized" (FOR SELECT)

- Location: sample-flawed-schema.sql:62
- Evidence: `create policy "orders_select_authorized" on public.orders for select to public using ( public.is_tenant_member(tenant_id) or auth.uid() = user_id or (auth.uid() is null) )`
- Impact: When no user is signed in, auth.uid() is null, the branch is true, and the policy returns rows to anonymous callers holding only the public anon key.
- Fix: F2 — see fix.sql

### [RED] CONST-TRUE — public.orders · policy "orders_update_staff" (FOR UPDATE)

- Location: sample-flawed-schema.sql:71
- Evidence: `create policy "orders_update_staff" on public.orders for update to public using (public.is_tenant_member(tenant_id) or true) with check (true)`
- Impact: No ownership check gates this write: any caller in scope can create or modify rows belonging to anyone.
- Fix: F1 — see fix.sql

### [RED] OR-TRUE — public.orders · policy "orders_update_staff" (FOR UPDATE)

- Location: sample-flawed-schema.sql:71
- Evidence: `create policy "orders_update_staff" on public.orders for update to public using (public.is_tenant_member(tenant_id) or true) with check (true)`
- Impact: The OR true makes the real condition dead code: the policy lets every caller in its role scope through, for every row.
- Fix: F1 — see fix.sql

### [RED] CONST-TRUE — public.order_items · policy "order_items_select_anyone" (FOR SELECT)

- Location: sample-flawed-schema.sql:77
- Evidence: `create policy "order_items_select_anyone" on public.order_items for select to public using (true)`
- Impact: The condition restricts nothing: every row of the table is exposed to the policy's role scope.
- Fix: F3 — see fix.sql

### [RED] OR-TRUE — public.payments · policy "payments_select_staff" (FOR SELECT)

- Location: sample-flawed-schema.sql:81
- Evidence: `create policy "payments_select_staff" on public.payments for select to public using (public.is_tenant_member(tenant_id) or true)`
- Impact: The OR true makes the real condition dead code: the policy lets every caller in its role scope through, for every row.
- Fix: F1 — see fix.sql

### [RED] CONST-TRUE — public.orders · policy "orders_insert_anyone" (FOR INSERT)

- Location: sample-flawed-schema.sql:86
- Evidence: `create policy "orders_insert_anyone" on public.orders for insert to public with check (true)`
- Impact: No ownership check gates this write: any caller in scope can create or modify rows belonging to anyone.
- Fix: F4 — see fix.sql

### [RED] CONST-TRUE — public.payments · policy "payments_insert_staff" (FOR INSERT)

- Location: sample-flawed-schema.sql:89
- Evidence: `create policy "payments_insert_staff" on public.payments for insert to public with check (true)`
- Impact: No ownership check gates this write: any caller in scope can create or modify rows belonging to anyone.
- Fix: F4 — see fix.sql

### [RED] PUBLIC-BUCKET — storage.buckets

- Location: sample-flawed-schema.sql:103
- Evidence: `bucket 'uploads' created with public = true`
- Impact: Files in a public bucket are downloadable by URL whether or not any list call succeeds. If this bucket holds user uploads, anyone with a file path can fetch them.
- Fix: F5 — see fix.sql

### [ORANGE] NO-POLICIES — public.tenant_members

- Location: sample-flawed-schema.sql:9
- Evidence: `RLS enabled on public.tenant_members; no CREATE POLICY found`
- Impact: All API access to this table is denied. Either the table is server-only by design (record that) or its policies were never written — a sign the schema was not reviewed end to end.
- Fix: checklist §1 — see fix.sql

### [ORANGE] VIEW-NO-INVOKER — public.order_totals

- Location: sample-flawed-schema.sql:107
- Evidence: `create view public.order_totals (no security_invoker option)`
- Impact: A plain view executes with its owner's privileges and bypasses the RLS policies of the tables underneath it.
- Fix: F6 — see fix.sql

### [ORANGE] DEFINER-FUNCTION — public.order_total_for

- Location: sample-flawed-schema.sql:112
- Evidence: `create function public.order_total_for(p_user_id uuid) security definer`
- Impact: Definer functions run with the owner's privileges and bypass RLS. Here: search_path is not pinned; it appears to trust a caller-supplied identity parameter; it never derives identity from auth.uid().
- Fix: F6 — see fix.sql

## Scope and limits

This is a static analysis of the input provided (migration files and/or
a pg_policies export). It does not connect to a live database. It
cannot see: dashboard edits that never landed in a migration, grants
or policies created outside the input, application-side authorization
bugs, or whether a scoped policy's predicate matches the business's
real ownership model. The live database is the truth — reconcile this
report against a fresh pg_policies export, and verify every fix with
the two-user retest in retest.md.

## Next steps

- Free browser self-check (nothing leaves your machine): https://shisanyue950901-beep.github.io/security-checkup/selfcheck.html
- Human review of the full schema, with fixes verified live: the USD 99 Quick Check at https://shisanyue950901-beep.github.io/security-checkup/deal-ready/
