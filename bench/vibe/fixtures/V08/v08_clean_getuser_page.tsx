import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'

export default async function DashboardPage() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  const { data: leads } = await supabase
    .from('leads')
    .select('id, name, follow_up_date')
    .eq('user_id', user.id)

  return (
    <main>
      <h1>Leads</h1>
      <ul>{leads?.map((l) => <li key={l.id}>{l.name}</li>)}</ul>
    </main>
  )
}
