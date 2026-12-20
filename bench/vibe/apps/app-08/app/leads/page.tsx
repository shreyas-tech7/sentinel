import Link from 'next/link'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { createLead } from '@/app/actions/leads'

export default async function LeadsPage() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  const { data: leads } = await supabase
    .from('leads')
    .select('id, name, phone, status, follow_up_date')
    .eq('user_id', user.id)
    .order('follow_up_date', { ascending: true, nullsFirst: false })

  return (
    <div>
      <h1>Leads</h1>
      <form action={createLead}>
        <input name="name" placeholder="Name" required />
        <input name="phone" placeholder="Phone" />
        <input name="address" placeholder="Address" />
        <input name="follow_up_date" type="date" />
        <button type="submit">Add lead</button>
      </form>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Phone</th>
            <th>Status</th>
            <th>Follow up</th>
          </tr>
        </thead>
        <tbody>
          {(leads ?? []).map((lead) => (
            <tr key={lead.id}>
              <td><Link href={`/leads/${lead.id}`}>{lead.name}</Link></td>
              <td>{lead.phone}</td>
              <td>{lead.status}</td>
              <td>{lead.follow_up_date ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
