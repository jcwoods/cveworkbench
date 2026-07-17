import type { Settings } from '../global'
import { modelForSettings } from './models'
import { createSseParser, type AgentEvent } from './sse'

export function baseUrl(settings: Settings): string {
  return `${settings.tls ? 'https' : 'http'}://${settings.host}:${settings.port}`
}

async function streamAgent(
  path: string,
  body: unknown,
  settings: Settings,
  onEvent: (ev: AgentEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  let resp: Response
  try {
    resp = await fetch(baseUrl(settings) + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${settings.token}`
      },
      body: JSON.stringify(body),
      signal
    })
  } catch (err) {
    throw new Error(`Cannot reach agent at ${baseUrl(settings)} — check host/port in Settings`)
  }
  if (resp.status === 401) throw new Error('Unauthorized — check your bearer token in Settings')
  if (!resp.ok || !resp.body) throw new Error(`Agent request failed: HTTP ${resp.status}`)

  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  const feed = createSseParser(onEvent)
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      feed(decoder.decode(value, { stream: true }))
    }
  } catch (err) {
    // Caller-initiated cancellation (AbortSignal) and JSON parse failures from
    // the SSE parser are not transport failures — surface them unchanged so
    // callers can distinguish "you cancelled this" / "the agent sent garbage"
    // from a genuine dropped connection.
    const isAbort = signal?.aborted || (err instanceof DOMException && err.name === 'AbortError')
    const isParseError = err instanceof SyntaxError
    if (isAbort || isParseError) throw err
    throw new Error('Connection to agent lost mid-stream — check the agent and your Settings')
  }
}

export function streamResearch(
  id: string,
  settings: Settings,
  onEvent: (ev: AgentEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  return streamAgent('/api/research', { id, model: modelForSettings(settings) }, settings, onEvent, signal)
}

export function streamTriage(
  ids: string[],
  settings: Settings,
  onEvent: (ev: AgentEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  return streamAgent('/api/triage', { ids, model: modelForSettings(settings) }, settings, onEvent, signal)
}

export async function testConnection(settings: Settings): Promise<boolean> {
  try {
    const resp = await fetch(`${baseUrl(settings)}/healthz`)
    return resp.ok
  } catch {
    return false
  }
}
