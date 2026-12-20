import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

const allowedOrigins = (process.env.ALLOWED_ORIGINS ?? 'https://app.example.com').split(',')

function corsHeaders(origin: string | null) {
  const ok = origin !== null && allowedOrigins.includes(origin)
  return {
    'Access-Control-Allow-Origin': ok ? origin : 'https://app.example.com',
    'Access-Control-Allow-Credentials': 'true',
    'Vary': 'Origin',
  }
}

export async function GET(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  const { data } = await supabase.from('invoices').select('*').eq('user_id', user.id)
  return NextResponse.json({ invoices: data }, { headers: corsHeaders(request.headers.get('origin')) })
}
