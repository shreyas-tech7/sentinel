import OpenAI from 'openai'
import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY })
const WINDOW_MS = 60_000
const MAX_CALLS = 10
const recent = new Map<string, number[]>()

function allow(userId: string) {
  const now = Date.now()
  const hits = (recent.get(userId) ?? []).filter((t) => now - t < WINDOW_MS)
  if (hits.length >= MAX_CALLS) return false
  hits.push(now)
  recent.set(userId, hits)
  return true
}

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  if (!allow(user.id)) return NextResponse.json({ error: 'Rate limit exceeded' }, { status: 429 })

  const { message } = await request.json()
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: message }],
  })
  return NextResponse.json({ reply: completion.choices[0].message.content })
}
