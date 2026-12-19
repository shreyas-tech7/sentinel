import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()

  if (!user) {
    return NextResponse.json({ error: 'You must sign in to post a job' }, { status: 401 })
  }

  const body = await request.json()
  if (!body.title || !body.description) {
    return NextResponse.json({ error: 'Title and description are required' }, { status: 400 })
  }

  let companyId = body.companyId as string | undefined
  if (!companyId) {
    const { data: company, error: companyError } = await supabase
      .from('companies')
      .upsert({ owner_id: user.id, name: body.companyName ?? 'My Company' })
      .select('id')
      .single()
    if (companyError) {
      return NextResponse.json({ error: companyError.message }, { status: 500 })
    }
    companyId = company.id
  }

  const { data: job, error } = await supabase
    .from('jobs')
    .insert({ company_id: companyId, title: body.title, description: body.description, location: body.location ?? null })
    .select('id')
    .single()

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 })
  }

  return NextResponse.json({ job })
}
