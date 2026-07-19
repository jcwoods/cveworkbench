import type { RunState } from '../App'
import type { Tab } from '../tabs/model'

export default function TriageView({
  tab,
  run,
  onRerun,
  onSelect
}: {
  tab: Extract<Tab, { kind: 'triage' }>
  run: RunState
  onRerun: () => void
  onSelect: (id: string) => void
}) {
  const rows = run.rows.length > 0 ? run.rows : (tab.result?.rows ?? [])
  const showStale = run.error !== '' && run.rows.length === 0 && tab.result !== undefined
  const toolCalls = run.toolCalls.length > 0 ? run.toolCalls : (tab.result?.toolCalls ?? [])
  const started = toolCalls.filter((t) => t.phase === 'start').length
  const completed = toolCalls.filter((t) => t.phase === 'end').length

  return (
    <div className="view">
      <div className="row">
        <strong>{tab.title}</strong>
        <span>({tab.ids.length} identifiers)</span>
        <button disabled={run.running} onClick={onRerun}>
          {run.running ? 'Triaging…' : 'Re-run'}
        </button>
        {run.running && run.status && <span>{run.status}…</span>}
      </div>
      {run.error && <p className="error">{run.error}</p>}
      {showStale && (
        <p className="stale-banner">Showing the last successful triage; the re-run above failed.</p>
      )}
      {toolCalls.length > 0 && (
        <details className="timeline" open={run.running}>
          <summary>
            Tool activity — {completed} of {started} lookups complete
          </summary>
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
      {rows.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Priority</th>
              <th>Vendor</th>
              <th>Product</th>
              <th>Versions</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={`${row.id}-${i}`} className="clickable" onClick={() => onSelect(row.id)}>
                <td>{row.id}</td>
                <td>
                  {row.error ? (
                    <span className="error" title={row.error}>
                      invalid
                    </span>
                  ) : (
                    <span
                      className={`priority-${row.priority}${row.reason ? ' has-reason' : ''}`}
                      title={row.reason || undefined}
                    >
                      {row.priority}
                    </span>
                  )}
                </td>
                <td>{row.vendor}</td>
                <td>{row.product}</td>
                <td>{row.versions?.join(', ')}</td>
                <td>{row.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}
