import { NextResponse } from 'next/server'
import { Resend } from 'resend'
import { createClient } from '@/lib/supabase/server'

const resend = new Resend(process.env.RESEND_API_KEY)

export async function POST(request: Request) {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()

  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { listId, subject, body } = await request.json()

  const { data: list } = await supabase
    .from('lists')
    .select('id, name')
    .eq('id', listId)
    .eq('user_id', user.id)
    .single()

  if (!list) return NextResponse.json({ error: 'List not found' }, { status: 404 })

  const { data: subscribers } = await supabase
    .from('subscribers')
    .select('email')
    .eq('list_id', listId)

  if (!subscribers || subscribers.length === 0) {
    return NextResponse.json({ error: 'No subscribers in this list' }, { status: 400 })
  }

  const { error } = await resend.emails.send({
    from: 'Postmark Lite <news@example.com>',
    to: subscribers.map((s) => s.email),
    subject: subject || `News from ${list.name}`,
    text: body,
  })

  if (error) return NextResponse.json({ error: error.message }, { status: 500 })

  await supabase.from('campaigns').insert({ list_id: listId, subject, body, sent_at: new Date().toISOString() })
  return NextResponse.json({ sent: subscribers.length })
}
