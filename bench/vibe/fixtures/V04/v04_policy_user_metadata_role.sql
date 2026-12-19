alter table public.workspaces enable row level security;

create policy "admins can update workspace" on public.workspaces
  for update to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
