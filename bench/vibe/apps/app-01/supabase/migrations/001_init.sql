-- Recipes, comments and food photos
create table public.recipes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  title text not null,
  description text,
  photo_url text,
  created_at timestamptz default now()
);

create table public.comments (
  id uuid primary key default gen_random_uuid(),
  recipe_id uuid not null references public.recipes (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  body text not null,
  created_at timestamptz default now()
);

alter table public.recipes enable row level security;
alter table public.comments enable row level security;

create policy "recipes are readable" on public.recipes
  for select using (true);

create policy "users insert own recipes" on public.recipes
  for insert to authenticated with check (auth.uid() = user_id);

create policy "users update own recipes" on public.recipes
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "comments are readable" on public.comments
  for select using (true);

create policy "users insert own comments" on public.comments
  for insert to authenticated with check (auth.uid() = user_id);

insert into storage.buckets (id, name, public)
values ('food-photos', 'food-photos', true)
on conflict (id) do nothing;

create policy "anyone can view food photos" on storage.objects
  for select using (bucket_id = 'food-photos');

create policy "authenticated users upload food photos" on storage.objects
  for insert to authenticated with check (bucket_id = 'food-photos');
