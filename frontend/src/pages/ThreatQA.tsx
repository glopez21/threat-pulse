import { useState, useRef, useEffect, useCallback } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiSend, FiMessageSquare, FiBookOpen, FiClock, FiZap, FiRefreshCw } from 'react-icons/fi'
import api from '../lib/api'

interface ChatMessage {
  id: string
  role: 'user' | 'assistant'
  content: string
  timestamp: Date
  citations?: Citation[]
  tables?: DataTable[]
}

interface Citation {
  source: string
  excerpt: string
  relevance: number
}

interface DataTable {
  headers: string[]
  rows: string[][]
  caption: string
}

interface Session {
  id: string
  title: string
  created_at: string
  message_count: number
}

const SUGGESTED_QUESTIONS = [
  'What are the latest CVEs affecting Apache?',
  'How to detect credential stuffing attacks?',
  'Explain MITRE ATT&CK technique T1059',
  'What indicators suggest a ransomware pre-encryption phase?',
  'Best practices for SOC triage of phishing alerts?',
  'How does lateral movement via PSExec work?',
]

function parseStreamingResponse(data: string): { content: string; citations?: Citation[]; tables?: DataTable[] } {
  try {
    const parsed = JSON.parse(data)
    return {
      content: parsed.answer || parsed.content || data,
      citations: parsed.citations || [],
      tables: parsed.tables || [],
    }
  } catch {
    return { content: data }
  }
}

export default function ThreatQA() {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [isStreaming, setIsStreaming] = useState(false)
  const [activeSession, setActiveSession] = useState<string | null>(null)
  const messagesEndRef = useRef<HTMLDivElement>(null)
  const abortRef = useRef<AbortController | null>(null)

  const { data: sessions, isLoading: sessionsLoading } = useQuery<Session[]>({
    queryKey: ['rag-sessions'],
    queryFn: async () => {
      try {
        const res = await api.get('/api/rag/sessions')
        return res.data
      } catch {
        return []
      }
    },
  })

  const scrollToBottom = useCallback(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [])

  useEffect(() => {
    scrollToBottom()
  }, [messages, scrollToBottom])

  const handleSend = async (question?: string) => {
    const query = question || input.trim()
    if (!query || isStreaming) return

    const userMsg: ChatMessage = {
      id: `user-${Date.now()}`,
      role: 'user',
      content: query,
      timestamp: new Date(),
    }

    setMessages(prev => [...prev, userMsg])
    setInput('')
    setIsStreaming(true)

    const assistantMsg: ChatMessage = {
      id: `assistant-${Date.now()}`,
      role: 'assistant',
      content: '',
      timestamp: new Date(),
      citations: [],
      tables: [],
    }

    setMessages(prev => [...prev, assistantMsg])

    try {
      abortRef.current = new AbortController()
      const response = await fetch(`${api.defaults.baseURL || ''}/api/rag/ask`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${localStorage.getItem('token')}`,
        },
        body: JSON.stringify({ question: query, session_id: activeSession }),
        signal: abortRef.current.signal,
      })

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`)
      }

      const reader = response.body?.getReader()
      if (!reader) {
        setMessages(prev =>
          prev.map(m => m.id === assistantMsg.id ? { ...m, content: 'No response stream available.' } : m)
        )
        setIsStreaming(false)
        return
      }

      const decoder = new TextDecoder()
      let accumulated = ''

      // eslint-disable-next-line no-constant-condition
      while (true) {
        const { done, value } = await reader.read()
        if (done) break

        const chunk = decoder.decode(value, { stream: true })
        accumulated += chunk

        const { content, citations, tables } = parseStreamingResponse(accumulated)

        setMessages(prev =>
          prev.map(m =>
            m.id === assistantMsg.id
              ? { ...m, content: content || accumulated, citations: citations || m.citations, tables: tables || m.tables }
              : m
          )
        )
      }
    } catch (err) {
      const error = err as Error
      if (error.name !== 'AbortError') {
        setMessages(prev =>
          prev.map(m =>
            m.id === assistantMsg.id
              ? { ...m, content: `Error: ${error.message || 'Failed to get response'}` }
              : m
          )
        )
      }
    } finally {
      setIsStreaming(false)
      abortRef.current = null
    }
  }

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSend()
    }
  }

  const handleStopStreaming = () => {
    abortRef.current?.abort()
    setIsStreaming(false)
  }

  return (
    <div className="flex h-[calc(100vh-6rem)] gap-4">
      <div className="flex-1 flex flex-col">
        <div className="flex items-center justify-between mb-4">
          <h1 className="text-2xl font-bold text-gray-100 flex items-center gap-2">
            <FiMessageSquare className="text-cyber-primary" />
            Threat Q&A
          </h1>
          <div className="flex items-center gap-2">
            {messages.length > 0 && (
              <button
                onClick={() => setMessages([])}
                className="flex items-center gap-1 px-3 py-1.5 text-sm text-gray-400 hover:text-gray-200 bg-cyber-dark border border-cyber-primary/20 rounded-lg transition-colors"
              >
                <FiRefreshCw className="text-xs" />
                Clear
              </button>
            )}
          </div>
        </div>

        {messages.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center">
            <div className="mb-8 text-center">
              <FiZap className="text-5xl text-cyber-primary mb-4 mx-auto" />
              <h2 className="text-xl font-semibold text-gray-200 mb-2">Ask about threats, CVEs, or TTPs</h2>
              <p className="text-gray-500 text-sm">Powered by RAG — responses cite real threat intelligence</p>
            </div>
            <div className="flex flex-wrap gap-2 max-w-2xl justify-center">
              {SUGGESTED_QUESTIONS.map((q) => (
                <button
                  key={q}
                  onClick={() => handleSend(q)}
                  className="px-3 py-2 text-sm bg-cyber-dark border border-cyber-primary/20 rounded-full text-gray-300 hover:border-cyber-primary/50 hover:text-cyber-primary transition-colors"
                >
                  {q}
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto space-y-4 mb-4 pr-2">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-[80%] rounded-lg p-4 ${
                    msg.role === 'user'
                      ? 'bg-cyber-primary/10 border border-cyber-primary/30 text-gray-200'
                      : 'bg-cyber-darker border border-cyber-primary/10 text-gray-300'
                  }`}
                >
                  <div className="whitespace-pre-wrap text-sm leading-relaxed">{msg.content}</div>

                  {msg.citations && msg.citations.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-cyber-primary/10">
                      <div className="flex items-center gap-1 text-xs text-gray-500 mb-2">
                        <FiBookOpen />
                        <span>Citations</span>
                      </div>
                      <div className="space-y-2">
                        {msg.citations.map((c, i) => (
                          <div key={i} className="text-xs bg-cyber-dark rounded p-2">
                            <span className="text-cyber-primary font-medium">{c.source}</span>
                            <p className="text-gray-400 mt-0.5 line-clamp-2">{c.excerpt}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {msg.tables && msg.tables.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-cyber-primary/10">
                      {msg.tables.map((table, ti) => (
                        <div key={ti} className="mb-3">
                          {table.caption && (
                            <p className="text-xs text-gray-500 mb-1">{table.caption}</p>
                          )}
                          <div className="overflow-x-auto">
                            <table className="w-full text-xs">
                              <thead>
                                <tr className="border-b border-cyber-primary/20">
                                  {table.headers.map((h, hi) => (
                                    <th key={hi} className="text-left text-gray-400 py-1 px-2 font-medium">
                                      {h}
                                    </th>
                                  ))}
                                </tr>
                              </thead>
                              <tbody>
                                {table.rows.map((row, ri) => (
                                  <tr key={ri} className="border-b border-cyber-primary/5">
                                    {row.map((cell, ci) => (
                                      <td key={ci} className="py-1 px-2 text-gray-300">{cell}</td>
                                    ))}
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="mt-2 flex items-center gap-1 text-xs text-gray-600">
                    <FiClock />
                    <span>{msg.timestamp.toLocaleTimeString()}</span>
                  </div>
                </div>
              </div>
            ))}
            <div ref={messagesEndRef} />
          </div>
        )}

        <div className="flex gap-2">
          <div className="flex-1 relative">
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask about threats, vulnerabilities, TTPs..."
              disabled={isStreaming}
              rows={1}
              className="w-full px-4 py-3 bg-cyber-dark border border-cyber-primary/20 rounded-lg text-gray-200 text-sm placeholder-gray-500 focus:outline-none focus:border-cyber-primary/50 resize-none"
            />
          </div>
          {isStreaming ? (
            <button
              onClick={handleStopStreaming}
              className="px-4 py-3 bg-cyber-danger text-white rounded-lg hover:opacity-90 transition-colors text-sm font-medium"
            >
              Stop
            </button>
          ) : (
            <button
              onClick={() => handleSend()}
              disabled={!input.trim()}
              className="px-4 py-3 bg-cyber-primary text-cyber-dark rounded-lg hover:opacity-90 disabled:opacity-30 transition-colors text-sm font-medium"
            >
              <FiSend />
            </button>
          )}
        </div>
      </div>

      <div className="w-72 bg-cyber-darker border border-cyber-primary/10 rounded-lg p-4 overflow-y-auto">
        <h3 className="text-sm font-semibold text-gray-200 mb-3">Sessions</h3>
        {sessionsLoading ? (
          <div className="text-gray-500 text-sm">Loading...</div>
        ) : sessions && sessions.length > 0 ? (
          <div className="space-y-2">
            {sessions.map((s) => (
              <button
                key={s.id}
                onClick={() => setActiveSession(s.id)}
                className={`w-full text-left p-3 rounded-lg border transition-colors ${
                  activeSession === s.id
                    ? 'bg-cyber-primary/10 border-cyber-primary/30 text-cyber-primary'
                    : 'bg-cyber-dark border-cyber-primary/10 text-gray-400 hover:border-cyber-primary/20'
                }`}
              >
                <div className="text-sm font-medium truncate">{s.title}</div>
                <div className="text-xs text-gray-500 mt-1">
                  {s.message_count} messages · {new Date(s.created_at).toLocaleDateString()}
                </div>
              </button>
            ))}
          </div>
        ) : (
          <p className="text-gray-500 text-xs">No sessions yet. Start asking questions!</p>
        )}

        <div className="mt-6 pt-4 border-t border-cyber-primary/10">
          <h4 className="text-xs font-semibold text-gray-400 uppercase mb-2">Quick Topics</h4>
          <div className="space-y-1.5">
            {['Malware Analysis', 'Network Forensics', 'Cloud Security', 'Incident Response', 'Threat Hunting'].map((topic) => (
              <button
                key={topic}
                onClick={() => handleSend(`Tell me about ${topic.toLowerCase()} best practices`)}
                className="w-full text-left px-3 py-2 text-xs text-gray-400 bg-cyber-dark rounded border border-cyber-primary/5 hover:border-cyber-primary/20 hover:text-gray-300 transition-colors"
              >
                {topic}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}