'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'

export function ImportForm({ listId }: { listId: string }) {
  const router = useRouter()
  const [csv, setCsv] = useState('')
  const [message, setMessage] = useState('')

  async function importSubscribers(e: React.FormEvent) {
    e.preventDefault()
    const res = await fetch(`/api/lists/${listId}/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ csv }),
    })
    const json = await res.json()
    setMessage(res.ok ? `Imported ${json.inserted} subscribers` : json.error)
    router.refresh()
  }

  return (
    <form onSubmit={importSubscribers} style={{ margin: '16px 0' }}>
      <h2>Import subscribers</h2>
      <textarea
        value={csv}
        onChange={(e) => setCsv(e.target.value)}
        rows={5}
        style={{ width: '100%' }}
        placeholder={'email,name\nada@example.com,Ada'}
      />
      <button type="submit">Import CSV</button>
      {message && <p>{message}</p>}
    </form>
  )
}
