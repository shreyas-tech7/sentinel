import { Resend } from 'resend'
import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

const resend = new Resend(process.env.RESEND_API_KEY ?? 'FAKE-resend-key-0013')

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { listId, subject, html } = await request.json()
  const { data: subscribers } = await supabase
    .from('subscribers')
    .select('email')
    .eq('list_id', listId)
  for (const s of subscribers ?? []) {
    await resend.emails.send({ from: 'news@example.com', to: s.email, subject, html })
  }
  return NextResponse.json({ sent: subscribers?.length ?? 0 })
}
