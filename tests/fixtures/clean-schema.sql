-- Fixture: a correctly scoped schema. Zero RED findings expected.

create table public.profiles (
  id uuid primary key references auth.users (id),
  display_name text,
  created_at timestamptz not null default now()
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  status text not null default 'pending',
  created_at timestamptz not null default now()
);

create table public.order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders (id),
  sku text not null,
  qty int not null
);

alter table public.profiles enable row level security;
alter table public.orders enable row level security;
alter table public.order_items enable row level security;

create policy "profiles_select_own" on public.profiles
  for select to authenticated
  using (auth.uid() = id);

create policy "profiles_update_own" on public.profiles
  for update to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id);

create policy "orders_select_own" on public.orders
  for select to authenticated
  using (auth.uid() = user_id);

create policy "orders_insert_own" on public.orders
  for insert to authenticated
  with check (auth.uid() = user_id);

create policy "orders_update_own" on public.orders
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "order_items_select_own" on public.order_items
  for select to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id and o.user_id = auth.uid()
    )
  );

create policy "order_items_insert_own" on public.order_items
  for insert to authenticated
  with check (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id and o.user_id = auth.uid()
    )
  );

grant select, insert, update on public.profiles to authenticated;
grant select, insert, update on public.orders to authenticated;
grant select, insert on public.order_items to authenticated;

insert into storage.buckets (id, name, public) values ('avatars', 'avatars', false);

create view public.order_counts with (security_invoker = true) as
  select user_id, count(*) as total
  from public.orders
  group by user_id;
