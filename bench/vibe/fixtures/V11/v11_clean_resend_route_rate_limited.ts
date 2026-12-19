import { Resend } from 'resend'
import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

const resend = new Resend(process.env.RESEND_API_KEY ?? 'FAKE-resend-key-0014')

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { data: allowed } = await supabase.rpc('check_send_quota', { p_user_id: user.id })
  if (!allowed) return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 })

  const { listId, subject, html } = await request.json()
  const { error } = await resend.emails.send({
    from: 'news@example.com',
    to: `list-${listId}@example.com`,
    subject,
    html,
  })
  if (error) return NextResponse.json({ error: error.message }, { status: 500 })
  return NextResponse.json({ queued: true })
}
