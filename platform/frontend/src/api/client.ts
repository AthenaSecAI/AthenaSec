/*
  Talks to the AthenaSec backend (backend/app/main.py, routes under /api/v1).

  Requests go to the same origin: in development Vite forwards /api to the
  backend (vite.config.ts), in production the web server does. That keeps
  the session cookie first-party, which the backend requires
  (httpOnly, SameSite=Strict).

  Every change (POST, PUT) sends the CSRF token the backend gave at sign-in,
  in the X-AthenaSec-CSRF header.
*/

const API_BASE = ((import.meta.env.VITE_API_URL as string | undefined) ?? '').replace(/\/$/, '')
const TIMEOUT_MS = 8000

let csrfToken: string | null = null

export function setCsrfToken(token: string | null) {
  csrfToken = token
}

export class ApiError extends Error {
  // null when the backend could not be reached at all
  status: number | null

  constructor(status: number | null, message: string) {
    super(message)
    this.status = status
  }

  get unreachable() {
    return this.status === null
  }
}

function responseError(status: number, data: unknown): ApiError {
  const detail = (data as { detail?: unknown } | null)?.detail
  if (detail === undefined && status >= 500) {
    return new ApiError(null, 'The AthenaSec backend could not be reached.')
  }
  const message =
    typeof detail === 'string'
      ? detail
      : Array.isArray(detail) && detail.length > 0 && detail.every((item) => typeof item === 'string')
        ? detail.join(' ')
        : Array.isArray(detail)
          ? 'The request was not valid.'
          : `Request failed (${status}).`
  return new ApiError(status, message)
}

type RequestOptions = {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE'
  body?: unknown
  timeoutMs?: number
  signal?: AbortSignal
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET'
  const headers: Record<string, string> = { Accept: 'application/json' }

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json'
  }

  if (method !== 'GET' && csrfToken) {
    headers['X-AthenaSec-CSRF'] = csrfToken
  }

  const controller = new AbortController()
  const cancel = () => controller.abort()
  if (options.signal?.aborted) cancel()
  options.signal?.addEventListener('abort', cancel, { once: true })
  const timer = window.setTimeout(() => controller.abort(), options.timeoutMs ?? TIMEOUT_MS)
  let response: Response
  let text: string

  try {
    response = await fetch(`${API_BASE}/api/v1${path}`, {
      method,
      headers,
      credentials: 'include',
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: controller.signal,
    })
    text = await response.text()
  } catch {
    throw new ApiError(null, 'The AthenaSec backend could not be reached.')
  } finally {
    window.clearTimeout(timer)
    options.signal?.removeEventListener('abort', cancel)
  }

  let data: unknown

  try {
    data = text ? JSON.parse(text) : null
  } catch {
    // Not JSON: a proxy error page, so the backend itself is not answering
    throw new ApiError(null, 'The AthenaSec backend could not be reached.')
  }

  if (!response.ok) {
    throw responseError(response.status, data)
  }

  return data as T
}

export async function* apiStream<T>(path: string, body: unknown, signal: AbortSignal) {
  const controller = new AbortController()
  const cancel = () => controller.abort()
  if (signal.aborted) cancel()
  signal.addEventListener('abort', cancel, { once: true })
  const timer = window.setTimeout(cancel, 50000)
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
  try {
    const response = await fetch(`${API_BASE}/api/v1${path}`, {
      method: 'POST',
      headers: {
        Accept: 'application/x-ndjson',
        'Content-Type': 'application/json',
        ...(csrfToken ? { 'X-AthenaSec-CSRF': csrfToken } : {}),
      },
      credentials: 'include',
      body: JSON.stringify(body),
      signal: controller.signal,
    })
    if (!response.ok) throw responseError(response.status, await response.json().catch(() => null))
    if (!response.body || !response.headers.get('content-type')?.includes('application/x-ndjson')) {
      throw new ApiError(null, 'The backend did not start a response stream.')
    }
    reader = response.body.getReader()
    const decoder = new TextDecoder()
    let pending = ''
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      const lines = (pending + decoder.decode(value, { stream: true })).split('\n')
      pending = lines.pop() ?? ''
      if (pending.length > 1024 * 1024) throw new ApiError(null, 'Athena response exceeded the stream limit.')
      for (const line of lines) {
        if (line.length > 1024 * 1024) throw new ApiError(null, 'Athena response exceeded the stream limit.')
        if (line.trim()) yield JSON.parse(line) as T
      }
    }
    if ((pending + decoder.decode()).trim()) throw new ApiError(null, 'The Athena response stream was interrupted.')
  } catch (error) {
    if (error instanceof ApiError) throw error
    if (controller.signal.aborted && !signal.aborted) throw new ApiError(504, 'Athena timed out. Try again.')
    throw new ApiError(null, 'The Athena response stream was interrupted.')
  } finally {
    window.clearTimeout(timer)
    signal.removeEventListener('abort', cancel)
    if (reader) await reader.cancel().catch(() => undefined)
  }
}

// Reads every page of a list route ({ total, items, next_cursor })
export async function apiList<T>(path: string, maxItems = 1000, signal?: AbortSignal): Promise<T[]> {
  const items: T[] = []
  let cursor: string | null = null
  const separator = path.includes('?') ? '&' : '?'

  do {
    const limit = Math.min(200, maxItems - items.length)
    const query: string = `${separator}limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`
    const page: { items: T[]; next_cursor: string | null } = await api(`${path}${query}`, { signal })

    items.push(...page.items)
    cursor = page.next_cursor
  } while (cursor && items.length < maxItems)

  return items
}
