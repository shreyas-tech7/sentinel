'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { createClient } from '@/lib/supabase/client'

export default function LoginPage() {
  const supabase = createClient()
  const router = useRouter()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')

  async function signIn() {
    const { error } = await supabase.auth.signInWithPassword({ email, password })
    if (error) {
      setError(error.message)
      return
    }
    router.push('/leads')
    router.refresh()
  }

  async function signUp() {
    const { error } = await supabase.auth.signUp({ email, password })
    if (error) setError(error.message)
  }

  return (
    <div>
      <h1>Sign in</h1>
      <input placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <br />
      <input type="password" placeholder="Password" value={password} onChange={(e) => setPassword(e.target.value)} />
      <br />
      <button onClick={signIn}>Sign in</button>
      <button onClick={signUp}>Create account</button>
      {error && <p style={{ color: 'crimson' }}>{error}</p>}
    </div>
  )
}
