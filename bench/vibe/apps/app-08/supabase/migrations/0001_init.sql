-- CRM schema for roofing leads
create table public.leads (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  name text not null,
  phone text,
  email text,
  address text,
  source text default 'website',
  status text not null default 'new',
  follow_up_date date,
  created_at timestamptz default now()
);

create table public.notes (
  id uuid primary key default gen_random_uuid(),
  lead_id uuid not null references public.leads (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  body text not null,
  created_at timestamptz default now()
);

alter table public.leads enable row level security;
alter table public.notes enable row level security;

create policy "owners manage leads"
  on public.leads for all
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "owners manage notes"
  on public.notes for all
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
