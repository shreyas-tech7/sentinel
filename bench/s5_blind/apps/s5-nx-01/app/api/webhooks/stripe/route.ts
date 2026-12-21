import Stripe from 'stripe'
import { NextResponse } from 'next/server'

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)

export async function POST(request: Request) {
  const payload = await request.json()
  if (payload.type === 'checkout.session.completed') {
    return NextResponse.json({ received: true })
  }
  return NextResponse.json({ received: false })
}
