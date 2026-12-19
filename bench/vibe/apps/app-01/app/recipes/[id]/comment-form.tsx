'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { createClient } from '@/lib/supabase/client'

export default function CommentForm({ recipeId }: { recipeId: string }) {
  const supabase = createClient()
  const router = useRouter()
  const [body, setBody] = useState('')
  const [error, setError] = useState<string | null>(null)

  async function submit() {
    const {
      data: { user },
    } = await supabase.auth.getUser()
    if (!user) {
      setError('Please log in to comment.')
      return
    }
    const { error } = await supabase
      .from('comments')
      .insert({ recipe_id: recipeId, user_id: user.id, body })
    if (error) {
      setError(error.message)
      return
    }
    setBody('')
    router.refresh()
  }

  return (
    <div>
      <textarea value={body} onChange={(e) => setBody(e.target.value)} placeholder="Add a comment" />
      <button onClick={submit}>Comment</button>
      {error && <p>{error}</p>}
    </div>
  )
}
