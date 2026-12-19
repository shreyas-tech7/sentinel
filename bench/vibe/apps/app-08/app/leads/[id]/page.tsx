import { notFound, redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { addNote, updateLeadStatus } from '@/app/actions/leads'

export default async function LeadPage({ params }: { params: { id: string } }) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  const { data: lead } = await supabase
    .from('leads')
    .select('id, name, phone, email, address, status, follow_up_date')
    .eq('id', params.id)
    .eq('user_id', user.id)
    .single()

  if (!lead) notFound()

  const { data: notes } = await supabase
    .from('notes')
    .select('id, body, created_at')
    .eq('lead_id', lead.id)
    .order('created_at', { ascending: false })

  return (
    <div>
      <h1>{lead.name}</h1>
      <p>{lead.phone} · {lead.email} · {lead.address}</p>
      <form action={updateLeadStatus}>
        <input type="hidden" name="lead_id" value={lead.id} />
        <select name="status" defaultValue={lead.status}>
          <option value="new">new</option>
          <option value="contacted">contacted</option>
          <option value="quoted">quoted</option>
          <option value="won">won</option>
          <option value="lost">lost</option>
        </select>
        <button type="submit">Update status</button>
      </form>
      <h2>Notes</h2>
      <form action={addNote}>
        <input type="hidden" name="lead_id" value={lead.id} />
        <textarea name="body" placeholder="Call notes" required />
        <button type="submit">Add note</button>
      </form>
      <ul>
        {(notes ?? []).map((note) => (
          <li key={note.id}>{note.body} <small>{note.created_at}</small></li>
        ))}
      </ul>
    </div>
  )
}
