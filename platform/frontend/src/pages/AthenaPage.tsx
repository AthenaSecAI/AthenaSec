import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { api, ApiError, apiStream } from '../api/client'
import type { Role } from '../types/appTypes'
import './athena.css'

type Reference = {
  source: string
  page?: 'alerts' | 'cases' | 'incident' | 'approvals'
  records?: Record<string, unknown>[]
}
type Turn = { role: 'user' | 'assistant'; text: string; references?: Reference[] }
type Summary = { id: string; title: string; updated_at: string }
type Conversation = Summary & { messages: Turn[]; version: number }
type StreamFrame =
  | { event: 'preview'; text: string }
  | { event: 'complete' } & Conversation
  | { event: 'error'; status: number; message: string }

const endpoint = '/athena/conversations'

function inlineMarkdown(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((part, index) => {
    if (part.startsWith('`') && part.endsWith('`')) return <code key={index}>{part.slice(1, -1)}</code>
    if (part.startsWith('**') && part.endsWith('**')) return <strong key={index}>{part.slice(2, -2)}</strong>
    return part
  })
}

function Markdown({ text }: { text: string }) {
  return text.split('\n').map((line, index) => {
    const heading = /^#{1,6}\s+(.+)$/.exec(line)
    if (heading) return <h3 key={index}>{inlineMarkdown(heading[1])}</h3>
    if (!line.trim()) return null
    return <p key={index}>{inlineMarkdown(line.replace(/^[-*]\s+/, '• '))}</p>
  })
}

function Sources({ references, role }: { references: Reference[]; role: Role | null }) {
  if (!references.length) return null
  return (
    <details className="athena-sources">
      <summary>Technical evidence</summary>
      {references.map((reference, index) => (
        <section key={index}>
          <h4>{reference.source}</h4>
          {reference.records?.map((record, position) => {
            const id = record.case_id ?? record.alert_id ?? record.approval_id ?? record.response_action_id
            const page = reference.page
            return typeof id === 'string' && page && (role === 'Analyst' || page === 'approvals') ? (
              <p key={position}><Link to={`/app/${page}`} state={{ highlight: id }}>{id}</Link></p>
            ) : typeof id === 'string' ? <p key={position}><code>{id}</code></p> : null
          })}
          <pre>{JSON.stringify(reference, null, 2)}</pre>
        </section>
      ))}
    </details>
  )
}

export default function AthenaPage({ role }: { role: Role | null }) {
  const [list, setList] = useState<Summary[]>([])
  const [current, setCurrent] = useState<Conversation | null>(null)
  const [question, setQuestion] = useState('')
  const [error, setError] = useState('')
  const [status, setStatus] = useState('')
  const [busy, setBusy] = useState(true)
  const [pending, setPending] = useState('')
  const [preview, setPreview] = useState('')
  const [renaming, setRenaming] = useState(false)
  const [title, setTitle] = useState('')
  const [deletePending, setDeletePending] = useState(false)
  const cancellation = useRef<AbortController | null>(null)
  const transcript = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const controller = new AbortController()
    api<Summary[]>(endpoint, { signal: controller.signal })
      .then(setList)
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) setError(errorText(failure))
      })
      .finally(() => {
        if (!controller.signal.aborted) setBusy(false)
      })
    return () => {
      controller.abort()
      cancellation.current?.abort()
      cancellation.current = null
    }
  }, [])

  useEffect(() => {
    if (transcript.current) transcript.current.scrollTop = transcript.current.scrollHeight
  }, [pending, preview, current])

  function accept(conversation: Conversation) {
    setCurrent(conversation)
    const { id, title, updated_at } = conversation
    setList((items) => [{ id, title, updated_at }, ...items.filter((item) => item.id !== id)])
  }

  async function select(id: string) {
    setBusy(true)
    setError('')
    setStatus('')
    setRenaming(false)
    setDeletePending(false)
    try {
      setCurrent(await api<Conversation>(`${endpoint}/${id}`))
      setQuestion('')
    } catch (failure) {
      setError(errorText(failure))
    } finally {
      setBusy(false)
    }
  }

  async function create() {
    setBusy(true)
    setError('')
    setStatus('')
    try {
      accept(await api<Conversation>(endpoint, { method: 'POST', body: {} }))
      setQuestion('')
      setRenaming(false)
      setDeletePending(false)
    } catch (failure) {
      setError(errorText(failure))
    } finally {
      setBusy(false)
    }
  }

  async function rename(event: FormEvent) {
    event.preventDefault()
    if (!current || busy || !title.trim()) return
    setBusy(true)
    setError('')
    try {
      accept(await api<Conversation>(`${endpoint}/${current.id}`, { method: 'PUT', body: { title } }))
      setRenaming(false)
    } catch (failure) {
      setError(errorText(failure))
    } finally {
      setBusy(false)
    }
  }

  async function remove() {
    if (!current || busy) return
    setBusy(true)
    setError('')
    try {
      await api(`${endpoint}/${current.id}`, { method: 'DELETE' })
      setList((items) => items.filter((item) => item.id !== current.id))
      setCurrent(null)
      setDeletePending(false)
      setQuestion('')
    } catch (failure) {
      setError(errorText(failure))
    } finally {
      setBusy(false)
    }
  }

  function cancelResponse() {
    const controller = cancellation.current
    cancellation.current = null
    controller?.abort()
    setStatus('Response cancelled. You can send the question again.')
    setPending('')
    setPreview('')
    setBusy(false)
  }

  async function send(event: FormEvent) {
    event.preventDefault()
    const text = question.trim()
    if (busy || !current || !text) return
    const controller = new AbortController()
    cancellation.current = controller
    setBusy(true)
    setError('')
    setStatus('')
    setPending(text)
    setPreview('')
    try {
      const path = `${endpoint}/${current.id}`
      let completed: Conversation | undefined
      for await (const frame of apiStream<StreamFrame>(`${path}/messages/stream`, { text }, controller.signal)) {
        if (cancellation.current !== controller) return
        if (frame.event === 'error') throw new ApiError(frame.status, frame.message)
        if (frame.event === 'preview') setPreview(frame.text)
        if (frame.event === 'complete') {
          completed = frame.version === current.version + 1
            ? { ...frame, messages: [...current.messages, ...frame.messages] }
            : await api<Conversation>(path, { signal: controller.signal })
          break
        }
      }
      if (cancellation.current !== controller) return
      if (!completed) throw new ApiError(null, 'Athena ended the stream before saving a reply.')
      accept(completed)
      setQuestion('')
    } catch (failure) {
      if (cancellation.current === controller) setError(errorText(failure))
    } finally {
      if (cancellation.current === controller) {
        cancellation.current = null
        setPending('')
        setPreview('')
        setBusy(false)
      }
    }
  }

  async function copy(text: string) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text)
      } else {
        const focused = document.activeElement
        const temporary = document.createElement('textarea')
        temporary.value = text
        temporary.style.position = 'fixed'
        temporary.style.opacity = '0'
        document.body.append(temporary)
        try {
          temporary.select()
          if (!document.execCommand('copy')) throw new Error('Copy failed')
        } finally {
          temporary.remove()
          if (focused instanceof HTMLElement) focused.focus()
        }
      }
      setStatus('Response copied.')
    } catch {
      setStatus('Clipboard access is unavailable in this browser.')
    }
  }

  return (
    <section className="page active" data-page-name="Athena">
      <div className="headline"><div><h1>Athena</h1><p className="sub">Ask about alerts, cases, and recorded response outcomes.</p></div></div>
      <div className="athena-layout">
        <aside className="card athena-history" aria-label="Conversations">
          <button className="btn primary" disabled={busy} type="button" onClick={() => void create()}>New conversation</button>
          <ul>
            {list.map((item) => (
              <li key={item.id}>
                <button className="btn" type="button" disabled={busy} aria-pressed={item.id === current?.id}
                  onClick={() => void select(item.id)}>{item.title}</button>
              </li>
            ))}
          </ul>
        </aside>
        <div className="card athena-chat">
          {error && <p className="notice" role="alert">{error}</p>}
          {status && <p role="status">{status}</p>}
          {!current ? <p>{busy ? 'Loading conversations…' : 'Select a conversation or start a new one.'}</p> : <>
            <header className="athena-toolbar">
              <h2>{current.title}</h2>
              <button className="btn small" type="button" disabled={busy}
                onClick={() => { setTitle(current.title); setRenaming(!renaming); setDeletePending(false) }}>Rename</button>
              <button className="btn small" type="button" disabled={busy}
                onClick={() => { setDeletePending(!deletePending); setRenaming(false) }}>Delete</button>
            </header>
            {renaming && <form className="athena-toolbar" onSubmit={(event) => void rename(event)}>
              <input className="field-input" aria-label="Conversation title" maxLength={100} required value={title}
                onChange={(event) => setTitle(event.target.value)} />
              <button className="btn" disabled={busy}>Save title</button>
            </form>}
            {deletePending && <div className="athena-toolbar">
              <span>Delete this conversation?</span>
              <button className="btn" type="button" disabled={busy} onClick={() => void remove()}>Confirm deletion</button>
              <button className="btn" type="button" onClick={() => setDeletePending(false)}>Cancel</button>
            </div>}
            <div className="athena-transcript" ref={transcript} aria-label="Conversation messages">
              {current.messages.map((turn, index) => (
                <article key={index} className={`athena-message ${turn.role}`}>
                  <strong>{turn.role === 'user' ? 'You' : 'Athena'}</strong>
                  {turn.role === 'user' ? <p>{turn.text}</p> : <>
                    <Markdown text={turn.text} />
                    <Sources references={turn.references ?? []} role={role} />
                    <button className="btn small" type="button" onClick={() => void copy(turn.text)}>Copy response</button>
                  </>}
                </article>
              ))}
              {pending && <article className="athena-message user"><strong>You</strong><p>{pending}</p></article>}
              {pending && (preview ? (
                <article className="athena-message assistant" aria-label="Athena is responding">
                  <strong>Athena</strong><Markdown text={preview} />
                </article>
              ) : <p role="status">Athena is reviewing the available records…</p>)}
            </div>
            <form className="athena-composer" onSubmit={(event) => void send(event)}>
              <textarea className="field-input" aria-label="Message to Athena" placeholder="Ask Athena…" rows={3}
                maxLength={2000} disabled={busy} value={question} onChange={(event) => setQuestion(event.target.value)} />
              {!pending && <button className="btn primary" disabled={busy || !question.trim()}>{error && question ? 'Retry' : 'Send'}</button>}
            </form>
            {pending && <button className="btn athena-cancel" type="button" onClick={cancelResponse}>Cancel response</button>}
          </>}
        </div>
      </div>
    </section>
  )
}

function errorText(error: unknown) {
  return error instanceof Error ? error.message : 'Athena is unavailable.'
}
