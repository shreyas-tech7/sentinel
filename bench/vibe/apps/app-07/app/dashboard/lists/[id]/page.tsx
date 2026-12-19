import { notFound, redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { ImportForm } from './import-form'

export default async function ListPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const supabase = await createClient()
  const {
    data: { user },
  } = await supabase.auth.getUser()

  if (!user) redirect('/login')

  const { data: list } = await supabase
    .from('lists')
    .select('id, name')
    .eq('id', id)
    .eq('user_id', user.id)
    .single()

  if (!list) notFound()

  const { data: subscribers } = await supabase
    .from('subscribers')
    .select('id, email, name, created_at')
    .eq('list_id', id)
    .order('created_at', { ascending: false })

  return (
    <section>
      <h1>{list.name}</h1>
      <p>{(subscribers ?? []).length} subscribers</p>
      <ImportForm listId={id} />
      <table>
        <thead>
          <tr>
            <th>Email</th>
            <th>Name</th>
          </tr>
        </thead>
        <tbody>
          {(subscribers ?? []).map((s) => (
            <tr key={s.id}>
              <td>{s.email}</td>
              <td>{s.name}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}
