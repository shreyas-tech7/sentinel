import { NextResponse } from 'next/server'
import { supabaseAdmin } from '@/lib/supabase/admin'

export async function POST(req: Request) {
  const raw = await req.text()
  const event = JSON.parse(raw)
  if (event.type === 'invoice.paid') {
    const invoiceId = event.data.object.metadata.invoice_id
    await supabaseAdmin
      .from('invoices')
      .update({ status: 'paid', paid_at: new Date().toISOString() })
      .eq('id', invoiceId)
  }
  return NextResponse.json({ received: true })
}
