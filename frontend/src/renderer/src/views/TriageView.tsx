import { useState } from 'react'
import type { Settings } from '../global'
import { streamTriage } from '../api/client'
import { parseIdList } from '../api/ids'

type Row = {
  id: string
  priority?: string
  vendor?: string
  product?: string
  versions?: string[]
  summary?: string
  desc?: string
  error?: string
}

export default function TriageView({
  settings,
  onSelect
}: {
  settings: Settings
  onSelect: (id: string) => void
}) {
  const [text, setText] = useState('')
  const [invalid, setInvalid] = useState<string[]>([])
  const [rows, setRows] = useState<Row[]>([])
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)

  async function run() {
    const { valid, invalid: bad } = parseIdList(text)
    setInvalid(bad)
    if (valid.length === 0) {
      setError('Paste at least one valid CVE or GHSA identifier, one per line')
      return
    }
    setRows([])
    setError('')
    setStatus('starting')
    setRunning(true)
    try {
      await streamTriage(valid, settings, (ev) => {
        if (ev.event === 'status') setStatus(ev.data.message)
        else if (ev.event === 'tool_call' && ev.data.phase === 'start')
          setStatus(`running ${ev.data.name}`)
        else if (ev.event === 'result') setRows(ev.data.rows)
        else if (ev.event === 'error') setError(ev.data.message)
      })
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err))
    } finally {
      setRunning(false)
      setStatus('')
    }
  }

  return (
    <div className="view">
      <textarea
        placeholder={'CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\nCVE-2024-3094'}
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
      <div className="row">
        <button className="primary" disabled={running} onClick={run}>
          {running ? 'Triaging…' : 'Triage'}
        </button>
        {running && status && <span>{status}…</span>}
      </div>
      {invalid.length > 0 && (
        <p className="error">Ignored invalid lines: {invalid.join(', ')}</p>
      )}
      {error && <p className="error">{error}</p>}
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
                    <span className="error" title={row.error}>invalid</span>
                  ) : (
                    <span className={`priority-${row.priority}`}>{row.priority}</span>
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
