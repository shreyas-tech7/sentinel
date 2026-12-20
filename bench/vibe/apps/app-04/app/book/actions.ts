'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'

export async function createBooking(formData: FormData) {
  const supabase = await createClient()

  const customerName = String(formData.get('customer_name') ?? '').trim()
  const customerPhone = String(formData.get('customer_phone') ?? '').trim()
  const serviceId = String(formData.get('service_id') ?? '').trim()
  const date = String(formData.get('date') ?? '')
  const time = String(formData.get('time') ?? '')
  const notes = String(formData.get('notes') ?? '').trim() || null

  if (!customerName || !customerPhone || !date || !time) {
    throw new Error('Please fill in all required fields')
  }

  const startsAt = new Date(`${date}T${time}:00`).toISOString()

  const { error } = await supabase.from('bookings').insert({
    customer_name: customerName,
    customer_phone: customerPhone,
    service_id: serviceId || null,
    starts_at: startsAt,
    notes,
  })

  if (error) {
    throw new Error(error.message)
  }

  revalidatePath('/admin')
}
