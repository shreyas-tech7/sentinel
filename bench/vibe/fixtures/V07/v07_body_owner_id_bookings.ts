'use server'

import { createClient } from '@/lib/supabase/server'

export async function getBookingsForOwner(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const ownerId = String(formData.get('ownerId'))
  const { data, error } = await supabase
    .from('bookings')
    .select('id, starts_at, customer_name')
    .eq('owner_id', ownerId)
  if (error) throw new Error(error.message)
  return data
}
