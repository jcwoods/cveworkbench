import { useEffect, useRef, useState } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import type { Settings } from '../global'
import { streamResearch } from '../api/client'
import { isValidId } from '../api/ids'
import { buildPrintHtml } from '../pdf/report'

type ToolCall = { phase: string; name: string; duration_ms?: number; input?: string }

export default function ResearchView({
  settings,
  initialId
}: {
  settings: Settings
  initialId: string
}) {
  const [id, setId] = useState(initialId)
  const [analyzedId, setAnalyzedId] = useState('')
  const [markdown, setMarkdown] = useState('')
  const [toolCalls, setToolCalls] = useState<ToolCall[]>([])
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)
  const [done, setDone] = useState(false)
  const markdownRef = useRef<HTMLDivElement>(null)
  const abortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    if (initialId) {
      setId(initialId)
      run(initialId)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialId])

  async function run(target: string) {
    const trimmed = target.trim()
    if (!isValidId(trimmed)) {
      setError('Enter a valid CVE (CVE-YYYY-NNNN…) or GHSA (GHSA-xxxx-xxxx-xxxx) identifier')
      return
    }
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setAnalyzedId(trimmed)
    setMarkdown('')
    setToolCalls([])
    setError('')
    setStatus('starting')
    setDone(false)
    setRunning(true)
    try {
      await streamResearch(
        trimmed,
        settings,
        (ev) => {
          if (ev.event === 'token') setMarkdown((m) => m + ev.data.text)
          else if (ev.event === 'status') setStatus(ev.data.message)
          else if (ev.event === 'tool_call') setToolCalls((t) => [...t, ev.data])
          else if (ev.event === 'result') {
            setMarkdown(ev.data.markdown)
            setDone(true)
          } else if (ev.event === 'error') setError(ev.data.message)
        },
        controller.signal
      )
    } catch (err) {
      if (controller.signal.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
        return
      }
      setError(String(err instanceof Error ? err.message : err))
    } finally {
      if (abortRef.current === controller) {
        setRunning(false)
        setStatus('')
      }
    }
  }

  async function exportPdf() {
    const body = markdownRef.current?.innerHTML ?? ''
    await window.cveworkbench.exportPdf(buildPrintHtml(analyzedId, body), `${analyzedId}.pdf`)
  }

  return (
    <div className="view">
      <div className="row">
        <input
          type="text"
          placeholder="CVE-2024-3094 or GHSA-jfh8-c2jp-5v3q"
          value={id}
          onChange={(e) => setId(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && !running && run(id)}
          style={{ maxWidth: '24rem' }}
        />
        <button className="primary" disabled={running} onClick={() => run(id)}>
          {running ? 'Analyzing…' : 'Analyze'}
        </button>
        {done && <button onClick={exportPdf}>Export PDF</button>}
        {running && status && <span>{status}…</span>}
      </div>
      {error && <p className="error">{error}</p>}
      {toolCalls.length > 0 && (
        <details className="timeline" open={running}>
          <summary>Tool activity ({toolCalls.filter((t) => t.phase === 'end').length} calls)</summary>
          <ul>
            {toolCalls.map((t, i) => (
              <li key={i}>
                {t.phase === 'start'
                  ? `→ ${t.name} ${t.input ?? ''}`
                  : `✓ ${t.name} (${t.duration_ms} ms)`}
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="markdown" ref={markdownRef}>
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{markdown}</ReactMarkdown>
      </div>
    </div>
  )
}
