create table public.lists (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  name text not null,
  created_at timestamptz default now()
);

create table public.subscribers (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references public.lists (id) on delete cascade,
  email text not null,
  name text,
  created_at timestamptz default now(),
  unique (list_id, email)
);

create table public.campaigns (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references public.lists (id) on delete cascade,
  subject text not null,
  body text not null,
  sent_at timestamptz,
  created_at timestamptz default now()
);

alter table public.lists enable row level security;
create policy "own lists" on public.lists for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

alter table public.subscribers enable row level security;
create policy "own subscribers" on public.subscribers for all
  using (exists (select 1 from public.lists l where l.id = list_id and l.user_id = auth.uid()))
  with check (exists (select 1 from public.lists l where l.id = list_id and l.user_id = auth.uid()));

alter table public.campaigns enable row level security;
create policy "own campaigns" on public.campaigns for all
  using (exists (select 1 from public.lists l where l.id = list_id and l.user_id = auth.uid()))
  with check (exists (select 1 from public.lists l where l.id = list_id and l.user_id = auth.uid()));
