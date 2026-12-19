export type Service = {
  id: string
  name: string
  duration_minutes: number
  price_cents: number
}

export type Booking = {
  id: string
  customer_name: string
  customer_phone: string
  service_id: string
  starts_at: string
  status: 'pending' | 'confirmed' | 'cancelled'
  notes: string | null
}

export const TIME_SLOTS = [
  '09:00', '10:00', '11:00', '12:00',
  '13:00', '14:00', '15:00', '16:00', '17:00',
]

export const SERVICES: Service[] = [
  { id: 'cut', name: 'Haircut', duration_minutes: 45, price_cents: 3500 },
  { id: 'color', name: 'Color', duration_minutes: 90, price_cents: 8000 },
  { id: 'styling', name: 'Blowout', duration_minutes: 30, price_cents: 2500 },
]

export function formatPrice(cents: number) {
  return `$${(cents / 100).toFixed(2)}`
}
