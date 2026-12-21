'use server'

import { createClient } from '@/lib/supabase/server'

export async function createListing(formData: FormData) {
  const supabase = await createClient()
  const { error } = await supabase
    .from('plant_listings')
    .insert({ title: String(formData.get('title') ?? '') })
  if (error) throw new Error(error.message)
}
