import { NextResponse } from 'next/server'
import { createClient } from '@/lib/supabase/server'
import { stripe } from '@/lib/stripe'

export async function POST(request: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })

  const { invoiceId } = await request.json()
  const { data: invoice, error } = await supabase
    .from('invoices')
    .select('*')
    .eq('id', invoiceId)
    .eq('user_id', user.id)
    .single()

  if (error || !invoice) {
    return NextResponse.json({ error: 'Invoice not found' }, { status: 404 })
  }

  const origin = request.headers.get('origin') ?? 'http://localhost:3000'
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    customer_email: invoice.client_email,
    line_items: [
      {
        price_data: {
          currency: invoice.currency,
          product_data: { name: `Invoice ${invoice.id.slice(0, 8)}` },
          unit_amount: invoice.amount_cents,
        },
        quantity: 1,
      },
    ],
    metadata: { invoice_id: invoice.id },
    success_url: `${origin}/dashboard?paid=1`,
    cancel_url: `${origin}/dashboard?paid=0`,
  })

  await supabase
    .from('invoices')
    .update({ stripe_session_id: session.id })
    .eq('id', invoice.id)

  return NextResponse.json({ url: session.url })
}
