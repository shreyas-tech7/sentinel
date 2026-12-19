alter table public.bookings enable row level security;

create policy "read own bookings" on public.bookings
  for select to authenticated using (auth.uid() = customer_id);

create policy "anon can insert bookings" on public.bookings
  for insert to anon with check (true);
