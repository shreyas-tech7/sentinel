insert into storage.buckets (id, name, public)
values ('resumes', 'resumes', false)
on conflict (id) do nothing;

create policy "users read own resumes"
  on storage.objects for select
  to authenticated
  using (bucket_id = 'resumes' and owner = auth.uid());

create policy "users upload own resumes"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'resumes' and owner = auth.uid());
