import { createBooking } from './actions'
import { SERVICES, TIME_SLOTS } from '@/lib/types'

export default function BookPage() {
  const today = new Date().toISOString().slice(0, 10)

  return (
    <section>
      <h1>Book an appointment</h1>
      <form action={createBooking}>
        <label>
          Name
          <input name="customer_name" required />
        </label>
        <label>
          Phone
          <input name="customer_phone" required />
        </label>
        <label>
          Service
          <select name="service_id" required>
            {SERVICES.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Date
          <input type="date" name="date" min={today} required />
        </label>
        <label>
          Time
          <select name="time" required>
            {TIME_SLOTS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </label>
        <label>
          Notes
          <textarea name="notes" rows={3} />
        </label>
        <button type="submit">Request booking</button>
      </form>
    </section>
  )
}
