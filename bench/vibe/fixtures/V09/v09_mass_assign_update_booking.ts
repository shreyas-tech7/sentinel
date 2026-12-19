'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'

export async function updateBooking(bookingId: string, formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const values = Object.fromEntries(formData.entries())
  const { error } = await supabase
    .from('bookings')
    .update(values)
    .eq('id', bookingId)
    .eq('customer_id', user.id)
  if (error) throw new Error(error.message)
  revalidatePath('/bookings')
}
