alter table public.notes enable row level security;

create policy "users can read own notes" on public.notes
  for select to authenticated using (auth.uid() = user_id);

create policy "authenticated users can insert notes" on public.notes
  for insert to authenticated;
