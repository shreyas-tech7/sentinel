import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { createAdminClient } from '@/lib/supabase/admin'

export async function POST(request: Request, { params }: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await params
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Not signed in' }, { status: 401 })

  const body = await request.json()
  const { data: invite, error } = await supabase
    .from('invites')
    .insert({ workspace_id: workspaceId, email: body.email, role: body.role ?? 'member', invited_by: user.id })
    .select()
    .single()

  if (error) return NextResponse.json({ error: error.message }, { status: 400 })

  const admin = createAdminClient()
  await admin.from('invite_events').insert({ invite_id: invite.id, kind: 'created' })

  return NextResponse.json({ invite })
}
