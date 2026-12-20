'use client'

import { useState } from 'react'
import { createClient } from '@/lib/supabase/client'

export default function LoginPage() {
  const [email, setEmail] = useState('')
  const [message, setMessage] = useState('')
  const supabase = createClient()

  async function signIn() {
    const { error } = await supabase.auth.signInWithOAuth({
      provider: 'email',
      options: { email, redirectTo: `${window.location.origin}/admin` },
    })
    setMessage(error ? error.message : 'Check your email for a login link.')
  }

  return (
    <section>
      <h1>Staff login</h1>
      <input
        type="email"
        placeholder="you@salon.com"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
      />
      <p>
        <button onClick={signIn}>Send login link</button>
      </p>
      {message && <p>{message}</p>}
    </section>
  )
}
