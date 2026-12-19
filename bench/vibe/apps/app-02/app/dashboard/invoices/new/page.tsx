'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'

export default function NewInvoicePage() {
  const router = useRouter()
  const [clientName, setClientName] = useState('')
  const [clientEmail, setClientEmail] = useState('')
  const [description, setDescription] = useState('')
  const [amount, setAmount] = useState('')
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const res = await fetch('/api/invoices', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: clientName,
        client_email: clientEmail,
        description,
        amount_cents: Math.round(parseFloat(amount) * 100),
      }),
    })
    if (!res.ok) {
      setError((await res.json()).error ?? 'Could not create invoice')
      return
    }
    router.push('/dashboard')
  }

  return (
    <form onSubmit={handleSubmit} style={{ padding: 48, maxWidth: 480 }}>
      <h1>New invoice</h1>
      <input placeholder="Client name" value={clientName} onChange={(e) => setClientName(e.target.value)} />
      <input placeholder="Client email" value={clientEmail} onChange={(e) => setClientEmail(e.target.value)} />
      <textarea placeholder="Description" value={description} onChange={(e) => setDescription(e.target.value)} />
      <input placeholder="Amount (USD)" value={amount} onChange={(e) => setAmount(e.target.value)} />
      <button type="submit">Create invoice</button>
      {error && <p>{error}</p>}
    </form>
  )
}
