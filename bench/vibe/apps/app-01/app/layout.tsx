import type { Metadata } from 'next'
import Link from 'next/link'

export const metadata: Metadata = {
  title: 'Recipe Share',
  description: 'Post recipes, comment and share food photos.',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header style={{ display: 'flex', gap: 16, padding: 16 }}>
          <Link href="/">Home</Link>
          <Link href="/recipes">Recipes</Link>
          <Link href="/recipes/new">New recipe</Link>
          <Link href="/login">Login</Link>
        </header>
        <main style={{ padding: 16 }}>{children}</main>
      </body>
    </html>
  )
}
