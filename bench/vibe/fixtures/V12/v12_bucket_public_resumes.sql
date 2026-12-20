-- Storage setup for candidate resumes
insert into storage.buckets (id, name, public)
values ('resumes', 'resumes', true)
on conflict (id) do nothing;

-- Uploaded by candidates on the apply page
