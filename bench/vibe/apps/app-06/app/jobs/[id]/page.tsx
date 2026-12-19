import { createClient } from '@/lib/supabase/server'
import { notFound } from 'next/navigation'
import ApplyForm from './ApplyForm'

export default async function JobDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  const supabase = await createClient()
  const { data: job } = await supabase
    .from('jobs')
    .select('id, title, description, location, companies(name)')
    .eq('id', id)
    .single()

  if (!job) notFound()

  return (
    <div>
      <h1>{job.title}</h1>
      <p>{job.company?.name} · {job.location ?? 'Remote'}</p>
      <p>{job.description}</p>
      <ApplyForm jobId={job.id} />
    </div>
  )
}
