import { createClient } from '@/lib/supabase/server'
import type { Booking } from '@/lib/types'

export const dynamic = 'force-dynamic'

export default async function AdminPage() {
  const supabase = await createClient()

  const { data: bookings, error } = await supabase
    .from('bookings')
    .select('id, customer_name, customer_phone, service_id, starts_at, status, notes')
    .order('starts_at', { ascending: true })

  if (error) {
    return <p>Could not load bookings: {error.message}</p>
  }

  const rows = (bookings ?? []) as Booking[]

  return (
    <section>
      <h1>All bookings</h1>
      {rows.length === 0 ? (
        <p>No bookings yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Customer</th>
              <th>Phone</th>
              <th>Status</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((b) => (
              <tr key={b.id}>
                <td>{new Date(b.starts_at).toLocaleString()}</td>
                <td>{b.customer_name}</td>
                <td>{b.customer_phone}</td>
                <td>{b.status}</td>
                <td>{b.notes ?? ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
