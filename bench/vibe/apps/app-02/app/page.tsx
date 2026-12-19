import Link from 'next/link'

export default function Home() {
  return (
    <main style={{ padding: 48, maxWidth: 720, margin: '0 auto' }}>
      <h1>InvoiceFlow</h1>
      <p>Send invoices to clients and get paid with Stripe.</p>
      <Link href="/login">Sign in</Link>
      {' · '}
      <Link href="/dashboard">Dashboard</Link>
    </main>
  )
}
