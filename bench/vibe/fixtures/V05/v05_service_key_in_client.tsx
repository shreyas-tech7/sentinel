'use client'

import { useEffect, useState } from 'react'
import { createClient } from '@supabase/supabase-js'

const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  'FAKE-service-role-key-0001',
)

export default function AdminUsersPage() {
  const [emails, setEmails] = useState<string[]>([])
  useEffect(() => {
    admin.auth.admin.listUsers().then(({ data }) => {
      setEmails((data?.users ?? []).map((u) => u.email ?? ''))
    })
  }, [])
  return <ul>{emails.map((e) => <li key={e}>{e}</li>)}</ul>
}
