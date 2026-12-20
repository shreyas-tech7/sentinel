create table public.plots (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  notes text,
  created_at timestamptz default now()
);

create table public.reservations (
  id uuid primary key default gen_random_uuid(),
  plot_id uuid references public.plots (id) on delete cascade,
  user_id uuid references auth.users (id),
  reserved_for date not null,
  created_at timestamptz default now()
);

create table public.profiles (
  id uuid primary key references auth.users (id),
  display_name text,
  role text default 'member'
);

alter table public.plots enable row level security;
alter table public.reservations enable row level security;

create policy "anyone can read plots" on public.plots
  for select using (true);

create policy "members can reserve" on public.reservations
  for insert with check (true);

create policy "owners update reservations" on public.reservations
  for update using (auth.uid() = user_id);

insert into storage.buckets (id, name, public)
values ('plot-photos', 'plot-photos', true);

create policy "public read photos" on storage.objects
  for select using (bucket_id = 'plot-photos');
