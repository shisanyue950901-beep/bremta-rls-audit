# Two-user retest checklist

Generated from the audit findings. Work it after applying fix.sql.
Only ever test apps you own or are authorized to test, and only
ever delete disposable accounts you created for the test.

## Setup

- [ ] Export the live policy inventory (schemaname, tablename, policyname, roles, cmd, qual, with_check from pg_policies) and save it, dated, as the after snapshot.
- [ ] Create two disposable users, A and B. Seed one row each (an order, a document) owned by A and B respectively.
- [ ] Prepare three callers: the bare anon key (anonymous), A's JWT, B's JWT.

## Live matrix — per affected table

### public.internal_notes

- [ ] Anonymous: GET /rest/v1/internal_notes → `[]` or 401/403 — never real rows
- [ ] User A: read A's own row in internal_notes by id → A's row only
- [ ] User A: read B's row in internal_notes by id → `[]` / 404 — B's data invisible
- [ ] User A: POST to internal_notes with the owner field set to B → rejected (policy violation)
- [ ] User A: PATCH B's row in internal_notes (e.g. change its owner/tenant fields) → rejected; row unchanged

### public.order_items

- [ ] Anonymous: GET /rest/v1/order_items → `[]` or 401/403 — never real rows
- [ ] User A: read A's own row in order_items by id → A's row only
- [ ] User A: read B's row in order_items by id → `[]` / 404 — B's data invisible
- [ ] User A: POST to order_items with the owner field set to B → rejected (policy violation)
- [ ] User A: PATCH B's row in order_items (e.g. change its owner/tenant fields) → rejected; row unchanged

### public.order_totals

- [ ] Anonymous: GET /rest/v1/order_totals → `[]` or 401/403 — never real rows
- [ ] User A: read A's own row in order_totals by id → A's row only
- [ ] User A: read B's row in order_totals by id → `[]` / 404 — B's data invisible
- [ ] User A: POST to order_totals with the owner field set to B → rejected (policy violation)
- [ ] User A: PATCH B's row in order_totals (e.g. change its owner/tenant fields) → rejected; row unchanged

### public.orders

- [ ] Anonymous: GET /rest/v1/orders → `[]` or 401/403 — never real rows
- [ ] User A: read A's own row in orders by id → A's row only
- [ ] User A: read B's row in orders by id → `[]` / 404 — B's data invisible
- [ ] User A: POST to orders with the owner field set to B → rejected (policy violation)
- [ ] User A: PATCH B's row in orders (e.g. change its owner/tenant fields) → rejected; row unchanged

### public.payments

- [ ] Anonymous: GET /rest/v1/payments → `[]` or 401/403 — never real rows
- [ ] User A: read A's own row in payments by id → A's row only
- [ ] User A: read B's row in payments by id → `[]` / 404 — B's data invisible
- [ ] User A: POST to payments with the owner field set to B → rejected (policy violation)
- [ ] User A: PATCH B's row in payments (e.g. change its owner/tenant fields) → rejected; row unchanged

### public.tenant_members

- [ ] Anonymous: GET /rest/v1/tenant_members → `[]` or 401/403 — never real rows
- [ ] User A: read A's own row in tenant_members by id → A's row only
- [ ] User A: read B's row in tenant_members by id → `[]` / 404 — B's data invisible
- [ ] User A: POST to tenant_members with the owner field set to B → rejected (policy violation)
- [ ] User A: PATCH B's row in tenant_members (e.g. change its owner/tenant fields) → rejected; row unchanged

## Per-finding re-checks

- [ ] [RED] NO-RLS — public.internal_notes: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: the legitimate flow the policy was serving still works.
- [ ] [RED] NULL-UID-BRANCH — policy "orders_select_authorized" on public.orders: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: the guest flow (e.g. tracking one order by its token) still returns exactly that one row.
- [ ] [RED] CONST-TRUE — policy "orders_update_staff" on public.orders: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: staff can still update rows inside their own tenant, and only there.
- [ ] [RED] OR-TRUE — policy "orders_update_staff" on public.orders: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: staff can still update rows inside their own tenant, and only there.
- [ ] [RED] CONST-TRUE — policy "order_items_select_anyone" on public.order_items: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: owners still read their own rows and their line items.
- [ ] [RED] OR-TRUE — policy "payments_select_staff" on public.payments: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: staff can still update rows inside their own tenant, and only there.
- [ ] [RED] CONST-TRUE — policy "orders_insert_anyone" on public.orders: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: customers can still create their own rows; a row carrying someone else's owner id is rejected.
- [ ] [RED] CONST-TRUE — policy "payments_insert_staff" on public.payments: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: customers can still create their own rows; a row carrying someone else's owner id is rejected.
- [ ] [RED] PUBLIC-BUCKET — storage.buckets: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: owners can still upload and download their own files; signed URLs still work.
- [ ] [ORANGE] NO-POLICIES — public.tenant_members: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: the legitimate flow the policy was serving still works.
- [ ] [ORANGE] VIEW-NO-INVOKER — public.order_totals: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: legitimate callers still get their own totals; another user's id returns nothing.
- [ ] [ORANGE] DEFINER-FUNCTION — public.order_total_for: re-run the detection that flagged it; the permissive text is gone from the live database. Then list ALL policies for that table + operation (permissive policies combine with OR — a second one can hold the hole open). Then repeat the matrix rows for the table, including: legitimate callers still get their own totals; another user's id returns nothing.

## Sign-off

| Field | Entry |
|---|---|
| Project / date / verifier | |
| After snapshot saved (location) | |
| Matrix deviations | |
| Flagged items re-checked | / total flagged |
| Open exceptions (with written justification) | |

Limits: this checklist verifies configuration, policies, and the tested request paths. It does not prove the absence of business-logic flaws, and it covers the evidence examined on the date above — re-run it after any schema, policy, or auth change.
