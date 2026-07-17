import { useRef } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import type { RunState } from '../App'
import type { Tab } from '../tabs/model'
import { buildPrintHtml } from '../pdf/report'

export default function ResearchView({
  tab,
  run,
  onRerun
}: {
  tab: Extract<Tab, { kind: 'research' }>
  run: RunState
  onRerun: () => void
}) {
  const markdownRef = useRef<HTMLDivElement>(null)

  const markdown = run.markdown !== '' ? run.markdown : (tab.result?.markdown ?? '')
  const toolCalls = run.toolCalls.length > 0 ? run.toolCalls : (tab.result?.toolCalls ?? [])
  const showStale = run.error !== '' && run.markdown === '' && tab.result !== undefined
  const canExport = !run.running && markdown !== ''

  async function exportPdf() {
    const body = markdownRef.current?.innerHTML ?? ''
    await window.cveworkbench.exportPdf(buildPrintHtml(tab.id, body), `${tab.id}.pdf`)
  }

  return (
    <div className="view">
      <div className="row">
        <strong>{tab.id}</strong>
        <button disabled={run.running} onClick={onRerun}>
          {run.running ? 'Analyzing…' : 'Re-run'}
        </button>
        {canExport && <button onClick={exportPdf}>Export PDF</button>}
        {run.running && run.status && <span>{run.status}…</span>}
      </div>
      {run.error && <p className="error">{run.error}</p>}
      {showStale && (
        <p className="stale-banner">
          Showing the last successful analysis; the re-run above failed.
        </p>
      )}
      {toolCalls.length > 0 && (
        <details className="timeline" open={run.running}>
          <summary>
            Tool activity ({toolCalls.filter((t) => t.phase === 'end').length} calls)
          </summary>
          <ul>
            {toolCalls.map((t, i) => (
              <li key={i}>
                {t.phase === 'start' ? `→ ${t.name} ${t.input ?? ''}` : `✓ ${t.name} (${t.duration_ms} ms)`}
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
