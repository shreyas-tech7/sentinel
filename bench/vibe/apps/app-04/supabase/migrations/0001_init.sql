create table public.services (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id) on delete cascade,
  name text not null,
  duration_minutes integer not null default 45,
  price_cents integer not null default 0,
  created_at timestamptz default now()
);

create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  customer_name text not null,
  customer_phone text not null,
  service_id uuid references public.services (id) on delete set null,
  starts_at timestamptz not null,
  status text not null default 'pending',
  notes text,
  created_at timestamptz default now()
);

alter table public.services enable row level security;
alter table public.bookings enable row level security;

create policy "anyone can view services"
  on public.services for select
  using (true);

create policy "customers can create bookings"
  on public.bookings for insert
  with check (true);

create policy "anyone can view bookings"
  on public.bookings for select
  using (true);

create policy "owner can update bookings"
  on public.bookings for update
  using (auth.role() = 'authenticated')
  with check (true);
