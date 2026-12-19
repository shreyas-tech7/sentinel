import Link from 'next/link'
import { SERVICES, formatPrice } from '@/lib/types'

export default function HomePage() {
  return (
    <section>
      <h1>Luna Hair Studio</h1>
      <p>Pick a time that works for you. We will confirm by phone.</p>
      <ul>
        {SERVICES.map((s) => (
          <li key={s.id}>
            {s.name} — {s.duration_minutes} min — {formatPrice(s.price_cents)}
          </li>
        ))}
      </ul>
      <p>
        <Link href="/book">Book an appointment</Link>
      </p>
    </section>
  )
}
