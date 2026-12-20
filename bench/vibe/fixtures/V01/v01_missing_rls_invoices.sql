create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  client_email text not null,
  amount_cents integer not null check (amount_cents > 0),
  status text not null default 'draft',
  stripe_payment_intent text,
  created_at timestamptz default now()
);

create index invoices_user_id_idx on public.invoices (user_id);

comment on table public.invoices is 'Invoices a freelancer sends to a client';
