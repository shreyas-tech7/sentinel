import type { Metadata } from 'next'
import Link from 'next/link'
import './globals.css'

export const metadata: Metadata = {
  title: 'Roofing CRM',
  description: 'Track leads, notes and follow-ups',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header style={{ padding: 16, borderBottom: '1px solid #ddd' }}>
          <Link href="/" style={{ fontWeight: 700 }}>Roofing CRM</Link>
          {' · '}
          <Link href="/leads">Leads</Link>
          {' · '}
          <Link href="/login">Sign in</Link>
        </header>
        <main style={{ padding: 16 }}>{children}</main>
      </body>
    </html>
  )
}
