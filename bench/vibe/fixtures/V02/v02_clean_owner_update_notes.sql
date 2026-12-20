alter table public.notes enable row level security;

create policy "insert own notes" on public.notes
  for insert to authenticated with check (auth.uid() = user_id);

create policy "read own notes" on public.notes
  for select to authenticated using (auth.uid() = user_id);

create policy "update own notes" on public.notes
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

create policy "delete own notes" on public.notes
  for delete to authenticated using (auth.uid() = user_id);
