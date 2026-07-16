import { useState } from 'react'
import type { Settings } from '../global'
import { testConnection } from '../api/client'

export default function SettingsView({
  settings,
  onSave
}: {
  settings: Settings
  onSave: (s: Settings) => void
}) {
  const [draft, setDraft] = useState<Settings>({ ...settings })
  const [testResult, setTestResult] = useState<'idle' | 'testing' | 'ok' | 'fail'>('idle')
  const [saved, setSaved] = useState(false)

  const update = (patch: Partial<Settings>) => {
    setDraft((d) => ({ ...d, ...patch }))
    setSaved(false)
    setTestResult('idle')
  }

  const runTest = async () => {
    setTestResult('testing')
    setTestResult((await testConnection(draft)) ? 'ok' : 'fail')
  }

  return (
    <div className="view">
      <h2>Agent Endpoint</h2>
      <fieldset>
        <label>Host</label>
        <input type="text" value={draft.host} onChange={(e) => update({ host: e.target.value })} />
        <label>Port</label>
        <input
          type="number"
          value={draft.port}
          onChange={(e) => update({ port: Number(e.target.value) })}
        />
        <label>
          <input
            type="checkbox"
            checked={draft.tls}
            onChange={(e) => update({ tls: e.target.checked })}
          />{' '}
          Use TLS (https)
        </label>
        <label>Bearer token</label>
        <input
          type="password"
          value={draft.token}
          onChange={(e) => update({ token: e.target.value })}
        />
        <div className="row">
          <button onClick={runTest}>Test connection</button>
          {testResult === 'testing' && <span>testing…</span>}
          {testResult === 'ok' && <span>✓ reachable</span>}
          {testResult === 'fail' && <span className="error">✗ unreachable</span>}
          <button
            className="primary"
            onClick={() => {
              onSave(draft)
              setSaved(true)
            }}
          >
            Save
          </button>
          {saved && <span>saved</span>}
        </div>
      </fieldset>
    </div>
  )
}
