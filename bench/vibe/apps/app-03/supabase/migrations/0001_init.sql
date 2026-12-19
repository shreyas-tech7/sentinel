create extension if not exists "pgcrypto";

create table public.chats (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  title text not null default 'New chat',
  created_at timestamptz not null default now()
);

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  chat_id uuid not null references public.chats (id) on delete cascade,
  role text not null check (role in ('user', 'assistant')),
  content text not null,
  created_at timestamptz not null default now()
);

create index messages_chat_id_idx on public.messages (chat_id);
create index chats_user_id_idx on public.chats (user_id);

alter table public.chats enable row level security;
alter table public.messages enable row level security;

create policy "Users see their own chats"
  on public.chats for select
  using (auth.uid() = user_id);

create policy "Users create their own chats"
  on public.chats for insert
  with check (auth.uid() = user_id);

create policy "Users delete their own chats"
  on public.chats for delete
  using (auth.uid() = user_id);

create policy "Users see messages in their chats"
  on public.messages for select
  using (
    exists (
      select 1 from public.chats c
      where c.id = messages.chat_id and c.user_id = auth.uid()
    )
  );

create policy "Users add messages to their chats"
  on public.messages for insert
  with check (
    exists (
      select 1 from public.chats c
      where c.id = messages.chat_id and c.user_id = auth.uid()
    )
  );
