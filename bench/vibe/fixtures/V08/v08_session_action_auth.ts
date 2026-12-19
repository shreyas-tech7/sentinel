'use server'

import { createClient } from '@/lib/supabase/server'

export async function createChatMessage(content: string) {
  const supabase = await createClient()
  const { data: { session } } = await supabase.auth.getSession()
  if (!session) throw new Error('Unauthorized')

  const { error } = await supabase
    .from('messages')
    .insert({ chat_id: session.user.id, role: 'user', content })
  if (error) throw new Error(error.message)
}
