import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function JobsPage() {
  const supabase = await createClient()
  const { data: jobs, error } = await supabase
    .from('jobs')
    .select('id, title, description, location, companies(name)')
    .order('created_at', { ascending: false })

  if (error) {
    return <p className="error">Could not load jobs: {error.message}</p>
  }

  return (
    <div>
      <h1>Open jobs</h1>
      {(!jobs || jobs.length === 0) && <p>No jobs yet.</p>}
      {jobs?.map((job) => (
        <div className="job-card" key={job.id}>
          <h2>
            <Link href={`/jobs/${job.id}`}>{job.title}</Link>
          </h2>
          <p>{job.company?.name} · {job.location ?? 'Remote'}</p>
          <p>{job.description.slice(0, 160)}</p>
        </div>
      ))}
    </div>
  )
}
