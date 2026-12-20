import type { ReactNode } from 'react'
import Link from 'next/link'

export const metadata = {
  title: 'Postmark Lite',
  description: 'Import subscribers and send email with Resend',
}

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: 'system-ui, sans-serif', margin: 0 }}>
        <header style={{ padding: 16, borderBottom: '1px solid #eee', display: 'flex', gap: 16 }}>
          <Link href="/">Postmark Lite</Link>
          <Link href="/dashboard">Dashboard</Link>
          <Link href="/login">Sign in</Link>
        </header>
        <main style={{ padding: 24, maxWidth: 880, margin: '0 auto' }}>{children}</main>
      </body>
    </html>
  )
}
