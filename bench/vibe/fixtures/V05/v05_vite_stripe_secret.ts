import Stripe from 'stripe'

export const stripe = new Stripe(
  import.meta.env.VITE_STRIPE_SECRET_KEY ?? 'FAKE-stripe-secret-key-0002',
  { apiVersion: '2024-06-20' },
)
