import Link from 'next/link'

export default function Home() {
  return (
    <main style={{ maxWidth: 640, margin: '80px auto', padding: 24 }}>
      <h1>Chatbot</h1>
      <p>Sign up and chat with an AI assistant. Your history is saved.</p>
      <div style={{ display: 'flex', gap: 12 }}>
        <Link href="/login">Sign in</Link>
        <Link href="/signup">Create account</Link>
      </div>
    </main>
  )
}
