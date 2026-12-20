import Link from 'next/link'
import { createClient } from '@/lib/supabase/server'

export default async function HomePage() {
  const supabase = await createClient()
  const { data: jobs } = await supabase
    .from('jobs')
    .select('id, title, location, created_at')
    .order('created_at', { ascending: false })
    .limit(5)

  return (
    <div>
      <h1>Find your next role</h1>
      <p>Browse open jobs or post one for your company.</p>
      <p>
        <Link href="/jobs">See all jobs</Link>
      </p>
      {jobs?.map((job) => (
        <div className="job-card" key={job.id}>
          <h3>
            <Link href={`/jobs/${job.id}`}>{job.title}</Link>
          </h3>
          <p>{job.location ?? 'Remote'}</p>
        </div>
      ))}
    </div>
  )
}
