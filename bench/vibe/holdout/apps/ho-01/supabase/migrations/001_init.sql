create extension if not exists "pgcrypto";

create table public.pets (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users (id) on delete cascade,
  name text not null,
  species text not null,
  created_at timestamptz default now()
);

create table public.visits (
  id uuid primary key default gen_random_uuid(),
  pet_id uuid references public.pets (id) on delete cascade not null,
  customer_id uuid references auth.users (id),
  visit_date date not null,
  reason text not null,
  notes text,
  created_at timestamptz default now()
);

create index visits_pet_idx on public.visits (pet_id);

alter table public.visits enable row level security;

create policy "anyone can request a visit"
  on public.visits for insert
  with check (true);

create policy "staff read visits"
  on public.visits for select
  to authenticated
  using (true);

insert into storage.buckets (id, name, public)
values ('vaccination-photos', 'vaccination-photos', true);

create policy "public read vaccination photos"
  on storage.objects for select
  using (bucket_id = 'vaccination-photos');

create policy "signed in users upload vaccination photos"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'vaccination-photos');
