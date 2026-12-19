'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'

export async function updateBooking(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const bookingId = String(formData.get('bookingId'))
  const status = String(formData.get('status'))
  const { error } = await supabase
    .from('bookings')
    .update({ status })
    .eq('id', bookingId)
    .eq('customer_id', user.id)
  if (error) throw new Error(error.message)
  revalidatePath('/bookings')
}
