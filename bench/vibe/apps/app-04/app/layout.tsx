import type { Metadata } from 'next'
import Link from 'next/link'
import './globals.css'

export const metadata: Metadata = {
  title: 'Luna Hair Studio',
  description: 'Book a haircut, color or blowout online.',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header style={{ display: 'flex', gap: 16, padding: 16 }}>
          <Link href="/">Luna Hair Studio</Link>
          <Link href="/book">Book</Link>
          <Link href="/admin">Staff</Link>
        </header>
        <main style={{ padding: 16 }}>{children}</main>
      </body>
    </html>
  )
}
