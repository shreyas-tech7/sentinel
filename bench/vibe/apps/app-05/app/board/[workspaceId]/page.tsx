import { notFound, redirect } from 'next/navigation'
import { createClient } from '@/lib/supabase/server'
import { TaskColumn } from './task-column'

export default async function BoardPage({ params }: { params: Promise<{ workspaceId: string }> }) {
  const { workspaceId } = await params
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  const { data: membership } = await supabase
    .from('workspace_members')
    .select('role')
    .eq('workspace_id', workspaceId)
    .eq('user_id', user.id)
    .maybeSingle()

  if (!membership) notFound()

  const { data: boards } = await supabase
    .from('boards')
    .select('id, title, tasks(id, title, status, position)')
    .eq('workspace_id', workspaceId)

  const board = boards?.[0]
  if (!board) return <p>No boards yet.</p>

  const tasks = (board.tasks ?? []).sort((a: any, b: any) => a.position - b.position)

  return (
    <div>
      <h1>{board.title}</h1>
      <p>Your role: {membership.role}</p>
      <div style={{ display: 'flex', gap: 16 }}>
        {['todo', 'doing', 'done'].map((status) => (
          <TaskColumn key={status} boardId={board.id} status={status}
            tasks={tasks.filter((t: any) => t.status === status)} />
        ))}
      </div>
    </div>
  )
}
