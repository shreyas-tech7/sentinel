alter table storage.objects enable row level security;

create policy "public can read resumes"
  on storage.objects for select
  to anon
  using (bucket_id = 'resumes');
