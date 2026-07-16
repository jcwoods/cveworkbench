import { useEffect, useState } from 'react'
import type { Settings } from './global'
import SettingsView from './views/SettingsView'

type Mode = 'research' | 'triage' | 'settings'

export default function App() {
  const [settings, setSettings] = useState<Settings | null>(null)
  const [mode, setMode] = useState<Mode>('research')

  useEffect(() => {
    window.cveworkbench.getSettings().then(setSettings)
  }, [])

  if (!settings) return null

  return (
    <div className="app">
      <nav>
        {(['research', 'triage', 'settings'] as Mode[]).map((m) => (
          <button key={m} className={mode === m ? 'active' : ''} onClick={() => setMode(m)}>
            {m[0].toUpperCase() + m.slice(1)}
          </button>
        ))}
      </nav>
      {mode === 'research' && <div>Research view (Task 17)</div>}
      {mode === 'triage' && <div>Triage view (Task 18)</div>}
      {mode === 'settings' && (
        <SettingsView
          settings={settings}
          onSave={(s) => {
            setSettings(s)
            window.cveworkbench.setSettings(s)
          }}
        />
      )}
    </div>
  )
}
