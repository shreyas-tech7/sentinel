create table public.plant_listings (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  owner_id uuid not null
);

create table public.exchange_requests (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  plant_id uuid not null
);
alter table public.exchange_requests enable row level security;

create policy "anyone can create exchange requests" on public.exchange_requests
  for insert to anon with check (true);

create table public.garden_roles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  role text not null
);
alter table public.garden_roles enable row level security;

create policy "garden leads update roles" on public.garden_roles
  for update to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'lead')
  with check ((auth.jwt() -> 'user_metadata' ->> 'role') = 'lead');

insert into storage.buckets (id, name, public)
values ('plant-photos', 'plant-photos', true)
on conflict (id) do nothing;
