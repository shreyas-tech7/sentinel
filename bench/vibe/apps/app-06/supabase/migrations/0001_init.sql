create table public.companies (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id) on delete cascade,
  name text not null,
  website text,
  created_at timestamptz not null default now()
);

create table public.jobs (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies (id) on delete cascade,
  title text not null,
  description text not null,
  location text,
  created_at timestamptz not null default now()
);

create table public.applications (
  id uuid primary key default gen_random_uuid(),
  job_id uuid not null references public.jobs (id) on delete cascade,
  candidate_id uuid not null references auth.users (id) on delete cascade,
  resume_path text not null,
  cover_note text,
  created_at timestamptz not null default now()
);

insert into storage.buckets (id, name, public)
values ('resumes', 'resumes', true)
on conflict (id) do nothing;

create policy "Anyone can view jobs"
  on public.jobs for select
  using (true);

create policy "Companies can insert jobs"
  on public.jobs for insert
  to authenticated
  with check (true);

create policy "Anyone can view companies"
  on public.companies for select
  using (true);

create policy "Users manage own company"
  on public.companies for all
  to authenticated
  using (auth.uid() = owner_id)
  with check (auth.uid() = owner_id);

create policy "Candidates upload resumes"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'resumes');

create policy "Public can read resumes"
  on storage.objects for select
  using (bucket_id = 'resumes');
