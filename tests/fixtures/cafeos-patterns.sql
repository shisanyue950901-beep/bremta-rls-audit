-- Fixture: three policy patterns verified in a real-world audit
-- (CafeOS, 2026-11). All three must report RED.

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users (id),
  tenant_id uuid not null,
  status text not null default 'pending',
  created_at timestamptz not null default now()
);

create table public.order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders (id),
  sku text not null,
  qty int not null
);

alter table public.orders enable row level security;
alter table public.order_items enable row level security;

create or replace function public.is_tenant_member(p_tenant_id uuid)
returns boolean language sql stable security invoker set search_path = '' as $$
  select exists (
    select 1 from public.tenant_members m
    where m.tenant_id = p_tenant_id and m.user_id = auth.uid()
  );
$$;

-- Pattern 1: anonymous branch in the USING clause.
create policy "orders_select_authorized" on public.orders
  for select to public
  using (
    (auth.uid() = user_id)
    or (auth.uid() is null)
  );

-- Pattern 2: OR true + WITH CHECK (true), FOR UPDATE TO public.
create policy "orders_update_staff" on public.orders
  for update to public
  using (public.is_tenant_member(tenant_id) or true)
  with check (true);

-- Pattern 3: select-anyone.
create policy "order_items_select_anyone" on public.order_items
  for select to public using (true);
