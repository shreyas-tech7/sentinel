alter table public.workspaces enable row level security;
alter table public.workspace_members enable row level security;
alter table public.boards enable row level security;
alter table public.tasks enable row level security;
alter table public.invites enable row level security;

create or replace function public.is_member(ws uuid)
returns boolean language sql security definer stable as $$
  select exists (
    select 1 from public.workspace_members
    where workspace_id = ws and user_id = auth.uid()
  );
$$;

create policy "members see workspaces" on public.workspaces
  for select using (public.is_member(id) or owner_id = auth.uid());

create policy "owners create workspaces" on public.workspaces
  for insert with check (owner_id = auth.uid());

create policy "members see memberships" on public.workspace_members
  for select using (public.is_member(workspace_id));

create policy "owner adds self as owner" on public.workspace_members
  for insert with check (user_id = auth.uid());

create policy "admins manage members" on public.workspace_members
  for delete using (
    exists (select 1 from public.workspace_members m
            where m.workspace_id = workspace_id and m.user_id = auth.uid() and m.role in ('owner','admin'))
  );

create policy "members see boards" on public.boards
  for select using (public.is_member(workspace_id));

create policy "members create boards" on public.boards
  for insert with check (public.is_member(workspace_id));

create policy "members see tasks" on public.tasks
  for select using (
    exists (select 1 from public.boards b where b.id = board_id and public.is_member(b.workspace_id))
  );

create policy "members create tasks" on public.tasks
  for insert with check (
    exists (select 1 from public.boards b where b.id = board_id and public.is_member(b.workspace_id))
  );

create policy "members update tasks" on public.tasks
  for update using (
    exists (select 1 from public.boards b where b.id = board_id and public.is_member(b.workspace_id))
  );

create policy "owners manage invites" on public.invites
  for all using (invited_by = auth.uid()) with check (invited_by = auth.uid());

create policy "invitee reads invite" on public.invites
  for select using (lower(email) = lower(auth.jwt() ->> 'email'));
