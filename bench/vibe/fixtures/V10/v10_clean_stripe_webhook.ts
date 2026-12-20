import { NextResponse } from 'next/server'
import Stripe from 'stripe'
import { supabaseAdmin } from '@/lib/supabase/admin'

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? 'FAKE-stripe-secret-key-0011')
const secret = process.env.STRIPE_WEBHOOK_SECRET ?? 'FAKE-stripe-webhook-secret-0011'

export async function POST(request: Request) {
  const body = await request.text()
  const signature = request.headers.get('stripe-signature')
  if (!signature) return NextResponse.json({ error: 'Missing signature' }, { status: 400 })

  let event: Stripe.Event
  try {
    event = stripe.webhooks.constructEvent(body, signature, secret)
  } catch {
    return NextResponse.json({ error: 'Invalid signature' }, { status: 400 })
  }

  if (event.type === 'invoice.paid') {
    const invoiceId = event.data.object.metadata.invoice_id
    await supabaseAdmin.from('invoices').update({ status: 'paid' }).eq('id', invoiceId)
  }
  return NextResponse.json({ received: true })
}
