create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  username text unique not null,
  bio text,
  created_at timestamptz default now()
);

alter table public.profiles enable row level security;

create policy "users insert own profile" on public.profiles
  for insert to authenticated with check (auth.uid() = id);

create policy "users update own profile" on public.profiles
  for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);

create policy "profiles are readable by signed-in users" on public.profiles
  for select to authenticated using (true);
