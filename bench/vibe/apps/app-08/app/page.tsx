import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function Home() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()

  if (!user) {
    return (
      <div>
        <h1>Roofing CRM</h1>
        <p>Track every lead from first call to signed contract.</p>
        <Link href="/login">Sign in to get started</Link>
      </div>
    )
  }

  const { count } = await supabase
    .from('leads')
    .select('*', { count: 'exact', head: true })
    .eq('user_id', user.id)

  return (
    <div>
      <h1>Dashboard</h1>
      <p>You have {count ?? 0} leads.</p>
      <Link href="/leads">Open leads</Link>
    </div>
  )
}
