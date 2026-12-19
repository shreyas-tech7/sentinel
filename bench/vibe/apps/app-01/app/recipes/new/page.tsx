'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { createClient } from '@/lib/supabase/client'

export default function NewRecipePage() {
  const supabase = createClient()
  const router = useRouter()
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [error, setError] = useState<string | null>(null)

  async function submit() {
    const {
      data: { user },
    } = await supabase.auth.getUser()
    if (!user) {
      router.push('/login')
      return
    }

    let photoUrl: string | null = null
    if (file) {
      const path = `${user.id}/${Date.now()}-${file.name}`
      const { error: uploadError } = await supabase.storage
        .from('food-photos')
        .upload(path, file)
      if (uploadError) {
        setError(uploadError.message)
        return
      }
      photoUrl = supabase.storage.from('food-photos').getPublicUrl(path).data.publicUrl
    }

    const { data, error } = await supabase
      .from('recipes')
      .insert({ user_id: user.id, title, description, photo_url: photoUrl })
      .select('id')
      .single()
    if (error) {
      setError(error.message)
      return
    }
    router.push(`/recipes/${data.id}`)
  }

  return (
    <div style={{ maxWidth: 480 }}>
      <h1>New recipe</h1>
      <input placeholder="Title" value={title} onChange={(e) => setTitle(e.target.value)} />
      <textarea
        placeholder="Description"
        value={description}
        onChange={(e) => setDescription(e.target.value)}
      />
      <input type="file" accept="image/*" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
      <button onClick={submit}>Post recipe</button>
      {error && <p>{error}</p>}
    </div>
  )
}
