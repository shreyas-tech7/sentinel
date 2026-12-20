alter table public.tasks enable row level security;

create policy "insert own tasks" on public.tasks
  for insert to authenticated with check (auth.uid() = owner_id);

create policy "update own tasks" on public.tasks
  for update to authenticated using (auth.uid() = owner_id) with check (auth.uid() = owner_id);

create policy "read own tasks" on public.tasks
  for select to authenticated using (auth.uid() = owner_id);
