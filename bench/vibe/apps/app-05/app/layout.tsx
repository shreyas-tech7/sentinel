import type { Metadata } from 'next'

export const metadata: Metadata = {
  title: 'Taskboard',
  description: 'A simple team task board',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header style={{ padding: 16, borderBottom: '1px solid #ddd' }}>
          <a href="/">Taskboard</a>
        </header>
        <main style={{ padding: 16 }}>{children}</main>
      </body>
    </html>
  )
}
