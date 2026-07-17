import { useRef, useState } from 'react'
import type { Settings } from '../global'
import { MODEL_TIERS } from '../api/models'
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
  const testSeq = useRef(0)

  const update = (patch: Partial<Settings>) => {
    setDraft((d) => ({ ...d, ...patch }))
    setSaved(false)
    setTestResult('idle')
    testSeq.current++
  }

  const runTest = async () => {
    const seq = ++testSeq.current
    setTestResult('testing')
    const ok = await testConnection(draft)
    if (seq === testSeq.current) setTestResult(ok ? 'ok' : 'fail')
  }

  const portInvalid = draft.port < 1 || draft.port > 65535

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
          onChange={(e) => {
            const port = Number(e.target.value)
            update({ port: Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 0 })
          }}
        />
        {portInvalid && <span className="error">Enter a port between 1 and 65535</span>}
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
        <label>Model cost</label>
        <select
          value={draft.modelTier ?? 'high'}
          onChange={(e) => update({ modelTier: e.target.value as Settings['modelTier'] })}
        >
          {Object.entries(MODEL_TIERS).map(([tier, { label }]) => (
            <option key={tier} value={tier}>
              {label}
            </option>
          ))}
        </select>
        <div className="row">
          <button onClick={runTest} disabled={testResult === 'testing' || portInvalid}>
            Test connection
          </button>
          {testResult === 'testing' && <span>testing…</span>}
          {testResult === 'ok' && <span>✓ reachable</span>}
          {testResult === 'fail' && <span className="error">✗ unreachable</span>}
          <button
            className="primary"
            disabled={portInvalid}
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
