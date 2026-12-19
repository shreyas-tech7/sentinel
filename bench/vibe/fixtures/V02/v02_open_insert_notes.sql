alter table public.notes enable row level security;

create policy "insert notes" on public.notes
  for insert with check (true);

create policy "read own notes" on public.notes
  for select to authenticated using (auth.uid() = user_id);
