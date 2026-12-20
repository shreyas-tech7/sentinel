import crypto from 'node:crypto'
import { NextResponse } from 'next/server'
import { supabaseAdmin } from '@/lib/supabase/admin'

const secret = process.env.GITHUB_WEBHOOK_SECRET ?? 'FAKE-github-webhook-secret-0012'

function validSignature(body: string, header: string | null) {
  if (!header) return false
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex')
  const a = Buffer.from(expected)
  const b = Buffer.from(header)
  return a.length === b.length && crypto.timingSafeEqual(a, b)
}

export async function POST(request: Request) {
  const body = await request.text()
  if (!validSignature(body, request.headers.get('x-hub-signature-256'))) {
    return NextResponse.json({ error: 'Invalid signature' }, { status: 401 })
  }
  const payload = JSON.parse(body)
  if (payload.action === 'closed') {
    await supabaseAdmin.from('deployments').update({ merged: true }).eq('pr_number', payload.pull_request.number)
  }
  return NextResponse.json({ ok: true })
}
