'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'

type Task = { id: string; title: string; status: string }

export function TaskColumn({ boardId, status, tasks }: { boardId: string; status: string; tasks: Task[] }) {
  const router = useRouter()
  const [title, setTitle] = useState('')

  async function addTask(e: React.FormEvent) {
    e.preventDefault()
    if (!title.trim()) return
    await fetch(`/api/boards/${boardId}/tasks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, status }),
    })
    setTitle('')
    router.refresh()
  }

  return (
    <div style={{ border: '1px solid #ddd', padding: 12, minWidth: 220 }}>
      <h2>{status}</h2>
      <ul>
        {tasks.map((t) => <li key={t.id}>{t.title}</li>)}
      </ul>
      <form onSubmit={addTask}>
        <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="New task" />
        <button type="submit">Add</button>
      </form>
    </div>
  )
}
