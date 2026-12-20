'use client'

import { useState } from 'react'
import { createClient } from '@/lib/supabase/client'

export default function ApplyForm({ jobId }: { jobId: string }) {
  const supabase = createClient()
  const [file, setFile] = useState<File | null>(null)
  const [note, setNote] = useState('')
  const [status, setStatus] = useState('')

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!file) {
      setStatus('Choose a PDF resume first.')
      return
    }
    setStatus('Uploading...')
    const path = `${jobId}/${Date.now()}-${file.name}`
    const { error: uploadError } = await supabase.storage.from('resumes').upload(path, file)
    if (uploadError) {
      setStatus(uploadError.message)
      return
    }
    const res = await fetch('/api/resumes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jobId, resumePath: path, coverNote: note }),
    })
    if (!res.ok) {
      setStatus('Could not submit application.')
      return
    }
    setStatus('Application sent!')
  }

  return (
    <form onSubmit={onSubmit}>
      <h2>Apply</h2>
      <div className="form-row">
        <label htmlFor="resume">Resume (PDF)</label>
        <input
          id="resume"
          type="file"
          accept="application/pdf"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
        />
      </div>
      <div className="form-row">
        <label htmlFor="note">Cover note</label>
        <textarea id="note" value={note} onChange={(e) => setNote(e.target.value)} />
      </div>
      <button type="submit">Submit application</button>
      <p>{status}</p>
    </form>
  )
}
