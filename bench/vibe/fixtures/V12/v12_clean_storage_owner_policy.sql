insert into storage.buckets (id, name, public)
values ('food-photos', 'food-photos', false)
on conflict (id) do nothing;

alter table storage.objects enable row level security;

create policy "owners manage their photos"
  on storage.objects for all
  to authenticated
  using (bucket_id = 'food-photos' and owner = auth.uid())
  with check (bucket_id = 'food-photos' and owner = auth.uid());
