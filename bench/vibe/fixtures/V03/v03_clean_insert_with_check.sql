alter table public.bookings enable row level security;

create policy "customers insert own bookings" on public.bookings
  for insert to authenticated
  with check (auth.uid() = customer_id and status = 'pending');

create policy "read own bookings" on public.bookings
  for select to authenticated using (auth.uid() = customer_id);
