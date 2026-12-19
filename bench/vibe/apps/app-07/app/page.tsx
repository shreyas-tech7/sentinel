import Link from 'next/link'

export default function HomePage() {
  return (
    <section>
      <h1>Newsletters without the clutter</h1>
      <p>Import your subscribers, write a campaign, send it with Resend.</p>
      <Link href="/dashboard">Open dashboard</Link>
    </section>
  )
}
