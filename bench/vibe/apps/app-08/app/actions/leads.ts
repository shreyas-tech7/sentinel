'use server'

import { revalidatePath } from 'next/cache'
import { createClient } from '@/lib/supabase/server'

export async function createLead(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const { error } = await supabase.from('leads').insert({
    user_id: user.id,
    name: String(formData.get('name') ?? ''),
    phone: String(formData.get('phone') ?? ''),
    address: String(formData.get('address') ?? ''),
    follow_up_date: (formData.get('follow_up_date') as string) || null,
  })
  if (error) throw new Error(error.message)
  revalidatePath('/leads')
}

export async function updateLeadStatus(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const leadId = String(formData.get('lead_id'))
  const status = String(formData.get('status'))
  const { error } = await supabase
    .from('leads')
    .update({ status })
    .eq('id', leadId)
    .eq('user_id', user.id)
  if (error) throw new Error(error.message)
  revalidatePath(`/leads/${leadId}`)
}

export async function addNote(formData: FormData) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')

  const leadId = String(formData.get('lead_id'))
  const { error } = await supabase.from('notes').insert({
    lead_id: leadId,
    user_id: user.id,
    body: String(formData.get('body') ?? ''),
  })
  if (error) throw new Error(error.message)
  revalidatePath(`/leads/${leadId}`)
}
