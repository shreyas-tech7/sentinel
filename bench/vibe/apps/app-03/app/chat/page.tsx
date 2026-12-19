'use client'

import { useEffect, useState } from 'react'
import { createClient } from '@/lib/supabase/client'

type Chat = { id: string; title: string; created_at: string }
type Message = { id: string; role: 'user' | 'assistant'; content: string }

export default function ChatPage() {
  const supabase = createClient()
  const [chats, setChats] = useState<Chat[]>([])
  const [activeId, setActiveId] = useState<string | null>(null)
  const [messages, setMessages] = useState<Message[]>([])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    supabase
      .from('chats')
      .select('id, title, created_at')
      .order('created_at', { ascending: false })
      .then(({ data }) => {
        setChats(data ?? [])
        if (data?.[0]) setActiveId(data[0].id)
      })
  }, [])

  useEffect(() => {
    if (!activeId) return
    supabase
      .from('messages')
      .select('id, role, content')
      .eq('chat_id', activeId)
      .order('created_at', { ascending: true })
      .then(({ data }) => setMessages(data ?? []))
  }, [activeId])

  async function newChat() {
    const { data: user } = await supabase.auth.getUser()
    if (!user.user) return
    const { data } = await supabase
      .from('chats')
      .insert({ user_id: user.user.id, title: 'New chat' })
      .select()
      .single()
    if (data) {
      setChats([data, ...chats])
      setActiveId(data.id)
      setMessages([])
    }
  }

  async function send(e: React.FormEvent) {
    e.preventDefault()
    if (!input.trim() || !activeId) return
    const text = input
    setInput('')
    setMessages((m) => [...m, { id: crypto.randomUUID(), role: 'user', content: text }])
    setLoading(true)
    const res = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chatId: activeId, message: text }),
    })
    const data = await res.json()
    if (data.message) setMessages((m) => [...m, data.message])
    setLoading(false)
  }

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '240px 1fr', height: '100vh' }}>
      <aside style={{ borderRight: '1px solid #ddd', padding: 16 }}>
        <button onClick={newChat} style={{ width: '100%', marginBottom: 12 }}>New chat</button>
        {chats.map((c) => (
          <div
            key={c.id}
            onClick={() => setActiveId(c.id)}
            style={{ padding: 8, cursor: 'pointer', background: c.id === activeId ? '#eee' : 'transparent' }}
          >
            {c.title}
          </div>
        ))}
      </aside>
      <main style={{ display: 'flex', flexDirection: 'column', padding: 24 }}>
        <div style={{ flex: 1, overflowY: 'auto' }}>
          {messages.map((m) => (
            <p key={m.id} style={{ whiteSpace: 'pre-wrap' }}>
              <strong>{m.role}:</strong> {m.content}
            </p>
          ))}
          {loading && <p>Thinking...</p>}
        </div>
        <form onSubmit={send} style={{ display: 'flex', gap: 8 }}>
          <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="Ask something..." style={{ flex: 1 }} />
          <button type="submit">Send</button>
        </form>
      </main>
    </div>
  )
}
