alter table public.recipes enable row level security;

create policy "owners update recipes" on public.recipes
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "read recipes" on public.recipes
  for select using (true);
