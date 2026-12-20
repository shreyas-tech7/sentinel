'use client'

import { useState } from 'react'
import { createClient } from '@/lib/supabase/client'

export default function NewJobPage() {
  const supabase = createClient()
  const [form, setForm] = useState({ title: '', description: '', location: '' })
  const [message, setMessage] = useState('')

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault()
    setMessage('Posting...')
    const res = await fetch('/api/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(form),
    })
    const data = await res.json()
    if (!res.ok) {
      setMessage(data.error ?? 'Something went wrong')
      return
    }
    window.location.href = `/jobs/${data.job.id}`
  }

  return (
    <form onSubmit={onSubmit}>
      <h1>Post a job</h1>
      <div className="form-row">
        <label htmlFor="title">Title</label>
        <input
          id="title"
          value={form.title}
          onChange={(e) => setForm({ ...form, title: e.target.value })}
          required
        />
      </div>
      <div className="form-row">
        <label htmlFor="location">Location</label>
        <input
          id="location"
          value={form.location}
          onChange={(e) => setForm({ ...form, location: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="description">Description</label>
        <textarea
          id="description"
          value={form.description}
          onChange={(e) => setForm({ ...form, description: e.target.value })}
          required
        />
      </div>
      <button type="submit">Publish job</button>
      <p>{message}</p>
    </form>
  )
}
