import { NextResponse } from 'next/server'
import OpenAI from 'openai'
import { createClient } from '@/lib/supabase/server'

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY })

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) {
    return NextResponse.json({ error: 'Not signed in' }, { status: 401 })
  }

  const { chatId, message } = await request.json()

  const { error: insertError } = await supabase
    .from('messages')
    .insert({ chat_id: chatId, role: 'user', content: message })
  if (insertError) {
    return NextResponse.json({ error: insertError.message }, { status: 500 })
  }

  const { data: history } = await supabase
    .from('messages')
    .select('role, content')
    .eq('chat_id', chatId)
    .order('created_at', { ascending: true })

  const completion = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: (history ?? []).map((m) => ({
      role: m.role as 'user' | 'assistant',
      content: m.content,
    })),
  })

  const reply = completion.choices[0]?.message?.content ?? ''

  const { data: saved, error: replyError } = await supabase
    .from('messages')
    .insert({ chat_id: chatId, role: 'assistant', content: reply })
    .select()
    .single()

  if (replyError) {
    return NextResponse.json({ error: replyError.message }, { status: 500 })
  }

  return NextResponse.json({ message: saved })
}
