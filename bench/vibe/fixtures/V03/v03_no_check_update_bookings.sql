alter table public.bookings enable row level security;

create policy "read own bookings" on public.bookings
  for select to authenticated using (auth.uid() = customer_id);

create policy "stylists can update bookings" on public.bookings
  for update to authenticated using (stylist_id = auth.uid());
