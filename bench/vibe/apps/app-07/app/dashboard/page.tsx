import Link from 'next/link'
import { redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'

export default async function DashboardPage() {
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()

  if (!user) redirect('/login')

  const { data: lists } = await supabase
    .from('lists')
    .select('id, name, created_at, subscribers(count)')
    .eq('user_id', user.id)
    .order('created_at', { ascending: false })

  return (
    <section>
      <h1>Your lists</h1>
      <form action="/api/lists" method="post">
        <input name="name" placeholder="New list name" required />
        <button type="submit">Create list</button>
      </form>
      <ul>
        {(lists ?? []).map((list: any) => (
          <li key={list.id}>
            <Link href={`/dashboard/lists/${list.id}`}>{list.name}</Link>
          </li>
        ))}
      </ul>
    </section>
  )
}
