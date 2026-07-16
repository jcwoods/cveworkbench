import { useEffect, useState } from 'react'
import type { Settings } from './global'
import ResearchView from './views/ResearchView'
import TriageView from './views/TriageView'
import SettingsView from './views/SettingsView'

type Mode = 'research' | 'triage' | 'settings'

export default function App() {
  const [settings, setSettings] = useState<Settings | null>(null)
  const [mode, setMode] = useState<Mode>('research')
  const [researchId, setResearchId] = useState('')

  useEffect(() => {
    window.cveworkbench.getSettings().then(setSettings)
  }, [])

  if (!settings) return null

  const openResearch = (id: string) => {
    setResearchId(id)
    setMode('research')
  }

  return (
    <div className="app">
      <nav>
        {(['research', 'triage', 'settings'] as Mode[]).map((m) => (
          <button key={m} className={mode === m ? 'active' : ''} onClick={() => setMode(m)}>
            {m[0].toUpperCase() + m.slice(1)}
          </button>
        ))}
      </nav>
      {mode === 'research' && <ResearchView settings={settings} initialId={researchId} />}
      {mode === 'triage' && <TriageView settings={settings} onSelect={openResearch} />}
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
