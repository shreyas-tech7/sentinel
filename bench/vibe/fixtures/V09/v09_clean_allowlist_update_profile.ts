import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

export async function PATCH(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const body = await request.json()
  const patch = {
    full_name: typeof body.full_name === 'string' ? body.full_name.slice(0, 80) : undefined,
    bio: typeof body.bio === 'string' ? body.bio.slice(0, 500) : undefined,
  }
  const allowed = Object.fromEntries(
    Object.entries(patch).filter(([, v]) => v !== undefined),
  )
  const { error } = await supabase.from('profiles').update(allowed).eq('id', user.id)
  if (error) return NextResponse.json({ error: error.message }, { status: 500 })
  return NextResponse.json({ ok: true })
}
