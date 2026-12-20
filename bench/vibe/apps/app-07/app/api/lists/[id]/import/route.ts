import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()

  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { data: list } = await supabase
    .from('lists')
    .select('id')
    .eq('id', id)
    .eq('user_id', user.id)
    .single()

  if (!list) return NextResponse.json({ error: 'List not found' }, { status: 404 })

  const { csv } = await request.json()
  const rows = String(csv ?? '')
    .split('\n')
    .slice(1)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [email, name] = line.split(',').map((part) => part.trim())
      return { list_id: id, email, name: name || null }
    })
    .filter((row) => row.email && row.email.includes('@'))

  if (rows.length === 0) return NextResponse.json({ error: 'No valid rows' }, { status: 400 })

  const { data, error } = await supabase
    .from('subscribers')
    .upsert(rows, { onConflict: 'list_id,email' })
    .select('id')

  if (error) return NextResponse.json({ error: error.message }, { status: 500 })
  return NextResponse.json({ inserted: data?.length ?? 0 })
}
