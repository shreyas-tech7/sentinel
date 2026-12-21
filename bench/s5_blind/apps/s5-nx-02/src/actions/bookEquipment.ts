'use server'

import { createClient } from '@/lib/supabase/server'

export async function bookEquipment(formData: FormData) {
  const supabase = await createClient()
  const { error } = await supabase
    .from('studio_bookings')
    .insert({ title: String(formData.get('title') ?? '') })
  if (error) throw new Error(error.message)
}
