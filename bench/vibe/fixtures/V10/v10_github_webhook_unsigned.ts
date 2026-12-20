import { NextResponse } from 'next/server'
import { supabaseAdmin } from '@/lib/supabase/admin'

export async function POST(request: Request) {
  const payload = await request.json()
  if (payload.action === 'closed' && payload.pull_request?.merged) {
    const { data } = await supabaseAdmin
      .from('deployments')
      .select('id, pr_number, environment')
      .eq('pr_number', payload.pull_request.number)
    return NextResponse.json({ deployments: data })
  }
  return NextResponse.json({ ok: true })
}
