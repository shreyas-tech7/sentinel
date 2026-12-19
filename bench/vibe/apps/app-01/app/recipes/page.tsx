import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function RecipesPage() {
  const supabase = await createClient()
  const { data: recipes } = await supabase
    .from('recipes')
    .select('id, title, description, photo_url, created_at')
    .order('created_at', { ascending: false })

  return (
    <div>
      <h1>Recipes</h1>
      <Link href="/recipes/new">New recipe</Link>
      <div style={{ display: 'grid', gap: 16 }}>
        {(recipes ?? []).map((recipe) => (
          <article key={recipe.id}>
            {recipe.photo_url && (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={recipe.photo_url} alt={recipe.title} width={240} />
            )}
            <h2>
              <Link href={`/recipes/${recipe.id}`}>{recipe.title}</Link>
            </h2>
            <p>{recipe.description}</p>
          </article>
        ))}
      </div>
    </div>
  )
}
