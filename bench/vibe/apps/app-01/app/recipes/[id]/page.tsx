import { notFound } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import CommentForm from './comment-form'

export default async function RecipePage({ params }: { params: { id: string } }) {
  const supabase = await createClient()
  const { data: recipe } = await supabase
    .from('recipes')
    .select('id, title, description, photo_url, created_at')
    .eq('id', params.id)
    .single()

  if (!recipe) notFound()

  const { data: comments } = await supabase
    .from('comments')
    .select('id, body, created_at, user_id')
    .eq('recipe_id', recipe.id)
    .order('created_at', { ascending: true })

  return (
    <div>
      <h1>{recipe.title}</h1>
      {recipe.photo_url && (
        // eslint-disable-next-line @next/next/no-img-element
        <img src={recipe.photo_url} alt={recipe.title} width={480} />
      )}
      <p>{recipe.description}</p>
      <h2>Comments</h2>
      <ul>
        {(comments ?? []).map((comment) => (
          <li key={comment.id}>{comment.body}</li>
        ))}
      </ul>
      <CommentForm recipeId={recipe.id} />
    </div>
  )
}
