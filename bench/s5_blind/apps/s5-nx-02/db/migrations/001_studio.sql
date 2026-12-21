create table public.studio_bookings (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  owner_id uuid not null
);

create table public.equipment_requests (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null,
  equipment_id uuid not null
);
alter table public.equipment_requests enable row level security;

create policy "anon can add equipment requests" on public.equipment_requests
  for insert to anon with check (true);

create table public.studio_members (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  role text not null
);
alter table public.studio_members enable row level security;

create policy "managers update studio members" on public.studio_members
  for update to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'manager')
  with check ((auth.jwt() -> 'user_metadata' ->> 'role') = 'manager');

insert into storage.buckets (id, name, public)
values ('studio-renders', 'studio-renders', true)
on conflict (id) do nothing;
