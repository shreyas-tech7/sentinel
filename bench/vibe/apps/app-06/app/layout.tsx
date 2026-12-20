import type { Metadata } from 'next'
import Link from 'next/link'
import './globals.css'

export const metadata: Metadata = {
  title: 'JobBoard',
  description: 'Post jobs and apply with your resume',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="site-header">
          <Link href="/">JobBoard</Link>
          <nav>
            <Link href="/jobs">Jobs</Link>
            <Link href="/jobs/new">Post a job</Link>
            <Link href="/login">Sign in</Link>
          </nav>
        </header>
        <main>{children}</main>
      </body>
    </html>
  )
}
