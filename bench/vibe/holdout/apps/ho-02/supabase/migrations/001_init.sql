-- Bookstore inventory and special orders
create table public.books (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  author text not null,
  isbn text,
  stock integer not null default 0,
  price_cents integer not null default 0,
  created_at timestamptz default now()
);

create table public.reservations (
  id uuid primary key default gen_random_uuid(),
  book_id uuid references public.books (id) on delete cascade,
  customer_name text not null,
  customer_email text,
  photo_path text,
  staff_id uuid references auth.users (id),
  created_at timestamptz default now()
);

alter table public.books enable row level security;
alter table public.reservations enable row level security;

create policy "anyone can browse books"
  on public.books for select
  using (true);

create policy "staff manage books"
  on public.books for all
  to authenticated
  using (true);

create policy "staff see reservations"
  on public.reservations for select
  to authenticated
  using (true);

create policy "staff create reservations"
  on public.reservations for insert
  to authenticated
  with check (true);

insert into storage.buckets (id, name, public)
values ('book-photos', 'book-photos', true)
on conflict (id) do nothing;

create policy "anyone uploads book photos"
  on storage.objects for insert
  to anon, authenticated
  with check (bucket_id = 'book-photos');

create policy "anyone views book photos"
  on storage.objects for select
  using (bucket_id = 'book-photos');
