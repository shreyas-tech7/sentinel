import { redirect } from 'next/navigation'
import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function DashboardPage() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  const { data: invoices } = await supabase
    .from('invoices')
    .select('id, client_name, amount_cents, currency, status, created_at')
    .order('created_at', { ascending: false })

  return (
    <main style={{ padding: 48 }}>
      <h1>Your invoices</h1>
      <Link href="/dashboard/invoices/new">New invoice</Link>
      <ul>
        {(invoices ?? []).map((inv) => (
          <li key={inv.id}>
            {inv.client_name} — {(inv.amount_cents / 100).toFixed(2)} {inv.currency.toUpperCase()} — {inv.status}
          </li>
        ))}
      </ul>
    </main>
  )
}
