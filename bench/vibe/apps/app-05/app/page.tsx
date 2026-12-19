import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function Home() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()

  if (!user) {
    return (
      <div>
        <h1>Taskboard</h1>
        <p>Organize tasks with your team.</p>
        <Link href="/login">Sign in</Link>
      </div>
    )
  }

  const { data: memberships } = await supabase
    .from('workspace_members')
    .select('workspace_id, role, workspaces(name)')
    .eq('user_id', user.id)

  return (
    <div>
      <h1>Your workspaces</h1>
      <ul>
        {(memberships ?? []).map((m: any) => (
          <li key={m.workspace_id}>
            <Link href={`/board/${m.workspace_id}`}>{m.workspaces?.name ?? m.workspace_id}</Link>
            <span> ({m.role})</span>
          </li>
        ))}
      </ul>
    </div>
  )
}
