'use server'

import { createClient } from '@/lib/supabase/server'

export async function listExchangeRequests(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const ownerId = String(formData.get('ownerId'))
  const { data, error } = await supabase
    .from('exchange_requests')
    .select('id, plant_id')
    .eq('owner_id', ownerId)
  if (error) throw new Error(error.message)
  return data
}
