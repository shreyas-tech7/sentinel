import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

export async function POST(request: Request) {
  const body = await request.json()
  const { jobId, resumePath, coverNote } = body

  if (!jobId || !resumePath) {
    return NextResponse.json({ error: 'Missing jobId or resumePath' }, { status: 400 })
  }

  const supabase = await createClient()
  const { data, error } = await supabase
    .from('applications')
    .insert({ job_id: jobId, candidate_id: 'anonymous', resume_path: resumePath, cover_note: coverNote ?? null })
    .select('id')
    .single()

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 })
  }

  return NextResponse.json({ application: data })
}

export async function GET(request: Request) {
  const supabase = await createClient()
  const { data, error } = await supabase
    .from('applications')
    .select('id, job_id, resume_path, cover_note, created_at')

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 })
  }

  return NextResponse.json({ applications: data })
}
