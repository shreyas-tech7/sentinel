alter table public.recipes enable row level security;

create policy "recipes are readable" on public.recipes
  for select using (true);

create policy "anyone can update a recipe" on public.recipes
  for update using (true) with check (true);
