create table public.recipe_comments (
  id uuid primary key default gen_random_uuid(),
  recipe_id uuid not null references public.recipes (id) on delete cascade,
  author_id uuid not null references auth.users (id),
  body text not null,
  created_at timestamptz default now()
);

create index recipe_comments_recipe_id_idx on public.recipe_comments (recipe_id);
