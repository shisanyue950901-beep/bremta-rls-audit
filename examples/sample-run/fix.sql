-- Bremta RLS Audit — generated fix migration
-- Review every block before applying. Expressions are reproduced from
-- the parsed input; ownership predicates marked TODO must be adapted
-- to your schema. Blocks are ordered so that enables and drops
-- precede the creates that depend on them. After applying, re-run the
-- audit and the two-user retest (retest.md) — an untested fix is a
-- claim, not a result.

-- [RED] PUBLIC-BUCKET (F5) — bucket 'uploads' (sample-flawed-schema.sql:103)
update storage.buckets set public = false where id = 'uploads';
-- Then scope storage.objects policies by owner folder, e.g.:
--   using (bucket_id = 'uploads' and (storage.foldername(name))[1] = auth.uid()::text)
-- and serve downloads through signed URLs.

-- [ORANGE] DEFINER-FUNCTION (F6) — public.order_total_for (sample-flawed-schema.sql:112)
-- Prefer SECURITY INVOKER. When elevation is truly required, pin the
-- search path, schema-qualify every object, derive identity from
-- auth.uid() (never from a parameter), and revoke default execute:
--   alter function public.order_total_for(p_user_id uuid) set search_path = '';
--   revoke execute on function public.order_total_for(p_user_id uuid) from public, anon, authenticated;
--   grant execute on function public.order_total_for(p_user_id uuid) to authenticated;
-- Note: ALTER FUNCTION takes argument TYPES only — strip parameter
-- names and defaults from the signature above before running it.

-- [RED] CONST-TRUE (F3) — policy "order_items_select_anyone" on public.order_items (sample-flawed-schema.sql:77)
drop policy "order_items_select_anyone" on public.order_items;

create policy "order_items_select_anyone" on public.order_items
  for select to authenticated
  using (auth.uid() = user_id);
-- TODO: replace the ownership predicate with your schema's owner column
-- or a parent-table EXISTS check, e.g.:
--   exists (select 1 from public.<parent> p where p.id = public.order_items.<parent_id> and p.user_id = auth.uid())

-- [RED] CONST-TRUE (F4) — policy "orders_insert_anyone" on public.orders (sample-flawed-schema.sql:86)
drop policy "orders_insert_anyone" on public.orders;

create policy "orders_insert_anyone" on public.orders
  for insert to authenticated
  with check (auth.uid() = user_id);
-- TODO: replace the ownership predicate with your schema's owner column
-- or a parent-table EXISTS check, e.g.:
--   exists (select 1 from public.<parent> p where p.id = public.orders.<parent_id> and p.user_id = auth.uid())

-- [RED] NULL-UID-BRANCH (F2) — policy "orders_select_authorized" on public.orders (sample-flawed-schema.sql:62)
drop policy "orders_select_authorized" on public.orders;

create policy "orders_select_authorized" on public.orders
  for select to authenticated
  using (public.is_tenant_member(tenant_id) or auth.uid() = user_id);
-- Per F2: if a guest flow (e.g. order tracking without an account) was
-- relying on the anonymous branch, serve it with a token-scoped RPC that
-- returns exactly one row for an unguessable token — never with a
-- table-wide anonymous policy.

-- [RED] CONST-TRUE, OR-TRUE (F1) — policy "orders_update_staff" on public.orders (sample-flawed-schema.sql:71)
drop policy "orders_update_staff" on public.orders;

create policy "orders_update_staff" on public.orders
  for update to authenticated
  using (public.is_tenant_member(tenant_id))
  with check (public.is_tenant_member(tenant_id));

-- [RED] CONST-TRUE (F4) — policy "payments_insert_staff" on public.payments (sample-flawed-schema.sql:89)
drop policy "payments_insert_staff" on public.payments;

create policy "payments_insert_staff" on public.payments
  for insert to authenticated
  with check (auth.uid() = user_id);
-- TODO: replace the ownership predicate with your schema's owner column
-- or a parent-table EXISTS check, e.g.:
--   exists (select 1 from public.<parent> p where p.id = public.payments.<parent_id> and p.user_id = auth.uid())
-- Per F4: if payment rows are written by a webhook / service role instead,
-- prefer revoking the insert path entirely:
-- revoke insert on public.payments from anon, authenticated;

-- [RED] OR-TRUE (F1) — policy "payments_select_staff" on public.payments (sample-flawed-schema.sql:81)
drop policy "payments_select_staff" on public.payments;

create policy "payments_select_staff" on public.payments
  for select to authenticated
  using (public.is_tenant_member(tenant_id));

-- [RED] NO-RLS (checklist §1) — table public.internal_notes (sample-flawed-schema.sql:42)
alter table public.internal_notes enable row level security;
-- With RLS on and no policies, API roles get no access. Add scoped
-- policies before shipping, for example:
-- create policy "internal_notes_select_own" on public.internal_notes
--   for select to authenticated using (auth.uid() = user_id);

-- [ORANGE] NO-POLICIES (checklist §1) — table public.tenant_members (sample-flawed-schema.sql:9)
-- RLS is on with zero policies: all API access is denied. If this table
-- is server-only by design, record that decision next to the migration.
-- Otherwise add scoped policies, for example:
--   create policy "tenant_members_select_own" on public.tenant_members
--     for select to authenticated using (auth.uid() = user_id);

-- [ORANGE] VIEW-NO-INVOKER (F6) — view public.order_totals (sample-flawed-schema.sql:107)
revoke all on public.order_totals from public, anon;
grant select on public.order_totals to authenticated;
-- On PostgreSQL 15+, also recreate the view with
--   with (security_invoker = true)
-- so it evaluates the underlying tables' RLS policies as the caller.
