import { NextResponse } from 'next/server'
import Stripe from 'stripe'
import { supabaseAdmin } from '@/lib/supabase/admin'

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? 'FAKE-stripe-secret-key-0010')

export async function POST(request: Request) {
  const event = await request.json()
  if (event.type === 'checkout.session.completed') {
    const invoiceId = event.data.object.metadata.invoice_id
    await stripe.invoices.pay(invoiceId).catch(() => null)
    await supabaseAdmin.from('invoices').update({ status: 'paid' }).eq('id', invoiceId)
  }
  return NextResponse.json({ received: true })
}
