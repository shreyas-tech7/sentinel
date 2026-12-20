-- Storage setup for invoice PDFs
insert into storage.buckets (id, name, public, file_size_limit)
values ('invoices', 'invoices', true, 10485760)
on conflict (id) do update set public = excluded.public;

-- 10 MB limit per invoice PDF
