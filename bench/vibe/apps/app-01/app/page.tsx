import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function HomePage() {
  const supabase = await createClient()
  const { data: recipes } = await supabase
    .from('recipes')
    .select('id, title, photo_url, created_at')
    .order('created_at', { ascending: false })
    .limit(10)

  return (
    <div>
      <h1>Latest recipes</h1>
      <ul>
        {(recipes ?? []).map((recipe) => (
          <li key={recipe.id}>
            <Link href={`/recipes/${recipe.id}`}>{recipe.title}</Link>
          </li>
        ))}
      </ul>
      {(recipes ?? []).length === 0 && (
        <p>
          No recipes yet. <Link href="/recipes/new">Share the first one.</Link>
        </p>
      )}
    </div>
  )
}
