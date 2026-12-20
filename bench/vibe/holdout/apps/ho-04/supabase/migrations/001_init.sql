-- Bike repair shop work orders

create extension if not exists "pgcrypto";

create table public.tickets (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid references auth.users (id) on delete cascade,
  ticket_number text unique not null,
  customer_name text not null,
  bike_model text,
  problem text not null,
  status text not null default 'received',
  created_at timestamptz not null default now()
);

create table public.ticket_photos (
  id uuid primary key default gen_random_uuid(),
  ticket_id uuid references public.tickets (id) on delete cascade,
  storage_path text not null,
  uploaded_by uuid references auth.users (id),
  created_at timestamptz not null default now()
);

alter table public.tickets enable row level security;
alter table public.ticket_photos enable row level security;

create policy "anyone can create a ticket"
  on public.tickets for insert
  with check (true);

create policy "anyone can view tickets"
  on public.tickets for select
  using (true);

create policy "staff can update tickets"
  on public.tickets for update
  using (true);

create policy "signed in users upload photos"
  on public.ticket_photos for insert
  to authenticated
  with check (true);

create policy "anyone views photo rows"
  on public.ticket_photos for select
  using (true);

insert into storage.buckets (id, name, public)
values ('damage-photos', 'damage-photos', true);

create policy "public read damage photos"
  on storage.objects for select
  using (bucket_id = 'damage-photos');

create policy "signed in users can upload damage photos"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'damage-photos');
