import { useEffect, useRef, useState } from 'react'
import type { Settings } from './global'
import { streamResearch, streamTriage } from './api/client'
import TabStrip from './tabs/TabStrip'
import {
  closeTab,
  createLauncherTab,
  createResearchTab,
  createSettingsTab,
  createTriageTab,
  deserializeTabs,
  findResearchTab,
  isExpired,
  serializeTabs,
  type Tab,
  type ToolCall,
  type TriageRowData
} from './tabs/model'
import LauncherView from './views/LauncherView'
import ResearchView from './views/ResearchView'
import SettingsView from './views/SettingsView'
import TriageView from './views/TriageView'

export type RunState = {
  running: boolean
  status: string
  error: string
  markdown: string
  toolCalls: ToolCall[]
  rows: TriageRowData[]
}

export const emptyRun = (): RunState => ({
  running: false,
  status: '',
  error: '',
  markdown: '',
  toolCalls: [],
  rows: []
})

export default function App() {
  const [settings, setSettings] = useState<Settings | null>(null)
  const [tabs, setTabs] = useState<Tab[]>([])
  const [activeId, setActiveId] = useState('')
  const [runs, setRuns] = useState<Record<string, RunState>>({})
  const settingsRef = useRef<Settings | null>(null)
  const aborts = useRef<Record<string, AbortController>>({})

  useEffect(() => {
    Promise.all([window.cveworkbench.getSettings(), window.cveworkbench.getTabs()]).then(
      ([loadedSettings, rawTabs]) => {
        settingsRef.current = loadedSettings
        setSettings(loadedSettings)
        const restored = deserializeTabs(rawTabs)
        const initial = restored.length > 0 ? restored : [createLauncherTab()]
        setTabs(initial)
        setActiveId(initial[0].tabId)
        maybeRerunExpired(initial[0], undefined)
      }
    )
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (tabs.length > 0) window.cveworkbench.setTabs(serializeTabs(tabs))
  }, [tabs])

  const patchRun = (tabId: string, patch: Partial<RunState>) =>
    setRuns((r) => ({ ...r, [tabId]: { ...(r[tabId] ?? emptyRun()), ...patch } }))

  const patchTab = (tabId: string, patch: object) =>
    setTabs((ts) => ts.map((t) => (t.tabId === tabId ? ({ ...t, ...patch } as Tab) : t)))

  async function runResearch(tabId: string, id: string) {
    if (!settingsRef.current) return
    aborts.current[tabId]?.abort()
    const controller = new AbortController()
    aborts.current[tabId] = controller
    const toolCalls: ToolCall[] = []
    setRuns((r) => ({ ...r, [tabId]: { ...emptyRun(), running: true, status: 'starting' } }))
    try {
      await streamResearch(
        id,
        settingsRef.current,
        (ev) => {
          if (ev.event === 'token') {
            setRuns((r) => ({
              ...r,
              [tabId]: { ...(r[tabId] ?? emptyRun()), markdown: (r[tabId]?.markdown ?? '') + ev.data.text }
            }))
          } else if (ev.event === 'status') patchRun(tabId, { status: ev.data.message })
          else if (ev.event === 'tool_call') {
            toolCalls.push(ev.data)
            patchRun(tabId, { toolCalls: [...toolCalls] })
          } else if (ev.event === 'result') {
            patchRun(tabId, { markdown: ev.data.markdown })
            patchTab(tabId, {
              result: { markdown: ev.data.markdown, toolCalls: [...toolCalls], completedAt: Date.now() }
            })
          } else if (ev.event === 'error') patchRun(tabId, { error: ev.data.message })
        },
        controller.signal
      )
    } catch (err) {
      if (!controller.signal.aborted) {
        patchRun(tabId, { error: String(err instanceof Error ? err.message : err) })
      }
    } finally {
      if (aborts.current[tabId] === controller) patchRun(tabId, { running: false, status: '' })
    }
  }

  async function runTriage(tabId: string, ids: string[]) {
    if (!settingsRef.current) return
    aborts.current[tabId]?.abort()
    const controller = new AbortController()
    aborts.current[tabId] = controller
    const toolCalls: ToolCall[] = []
    setRuns((r) => ({ ...r, [tabId]: { ...emptyRun(), running: true, status: 'starting' } }))
    try {
      await streamTriage(
        ids,
        settingsRef.current,
        (ev) => {
          // The token stream is the JSON being generated, so it is deliberately
          // ignored here; tool_call/status events give live progress without
          // ever surfacing the in-progress JSON.
          if (ev.event === 'status') patchRun(tabId, { status: ev.data.message })
          else if (ev.event === 'tool_call') {
            toolCalls.push(ev.data)
            const patch: Partial<RunState> = { toolCalls: [...toolCalls] }
            if (ev.data.phase === 'start') patch.status = `running ${ev.data.name}`
            patchRun(tabId, patch)
          } else if (ev.event === 'result') {
            patchRun(tabId, { rows: ev.data.rows })
            patchTab(tabId, {
              result: { rows: ev.data.rows, toolCalls: [...toolCalls], completedAt: Date.now() }
            })
          } else if (ev.event === 'error') patchRun(tabId, { error: ev.data.message })
        },
        controller.signal
      )
    } catch (err) {
      if (!controller.signal.aborted) {
        patchRun(tabId, { error: String(err instanceof Error ? err.message : err) })
      }
    } finally {
      if (aborts.current[tabId] === controller) patchRun(tabId, { running: false, status: '' })
    }
  }

  function maybeRerunExpired(tab: Tab | undefined, run: RunState | undefined) {
    if (!tab || run?.running) return
    if (tab.kind === 'research' && isExpired(tab.result?.completedAt)) runResearch(tab.tabId, tab.id)
    else if (tab.kind === 'triage' && isExpired(tab.result?.completedAt)) runTriage(tab.tabId, tab.ids)
  }

  function activateTab(tabId: string, inTabs: Tab[] = tabs) {
    setActiveId(tabId)
    maybeRerunExpired(inTabs.find((t) => t.tabId === tabId), runs[tabId])
  }

  function openResearch(id: string) {
    const existing = findResearchTab(tabs, id)
    if (existing) {
      activateTab(existing.tabId)
      return
    }
    const tab = createResearchTab(id)
    setTabs((ts) => [...ts, tab])
    setActiveId(tab.tabId)
    runResearch(tab.tabId, id)
  }

  function submitResearchFromLauncher(launcherTabId: string, id: string) {
    const existing = findResearchTab(tabs, id)
    if (existing) {
      const next = closeTab(tabs, existing.tabId, launcherTabId)
      setTabs(next.tabs)
      activateTab(existing.tabId, next.tabs)
      return
    }
    const tab = createResearchTab(id)
    setTabs((ts) => ts.map((t) => (t.tabId === launcherTabId ? tab : t)))
    setActiveId(tab.tabId)
    runResearch(tab.tabId, id)
  }

  function submitTriageFromLauncher(launcherTabId: string, ids: string[]) {
    const tab = createTriageTab(ids)
    setTabs((ts) => ts.map((t) => (t.tabId === launcherTabId ? tab : t)))
    setActiveId(tab.tabId)
    runTriage(tab.tabId, ids)
  }

  function handleClose(tabId: string) {
    aborts.current[tabId]?.abort()
    delete aborts.current[tabId]
    setRuns((r) => {
      const { [tabId]: _closed, ...rest } = r
      return rest
    })
    const next = closeTab(tabs, activeId, tabId)
    setTabs(next.tabs)
    if (next.activeId !== activeId) activateTab(next.activeId, next.tabs)
  }

  function openLauncher() {
    const tab = createLauncherTab()
    setTabs((ts) => [...ts, tab])
    setActiveId(tab.tabId)
  }

  function openSettings() {
    const existing = tabs.find((t) => t.kind === 'settings')
    if (existing) {
      setActiveId(existing.tabId)
      return
    }
    const tab = createSettingsTab()
    setTabs((ts) => [...ts, tab])
    setActiveId(tab.tabId)
  }

  if (!settings) return null

  const active = tabs.find((t) => t.tabId === activeId)
  const run = runs[activeId] ?? emptyRun()

  return (
    <div className="app">
      <TabStrip
        tabs={tabs}
        activeId={activeId}
        running={Object.fromEntries(tabs.map((t) => [t.tabId, runs[t.tabId]?.running ?? false]))}
        onSelect={activateTab}
        onClose={handleClose}
        onNew={openLauncher}
        onSettings={openSettings}
      />
      {active?.kind === 'launcher' && (
        <LauncherView
          onResearch={(id) => submitResearchFromLauncher(active.tabId, id)}
          onTriage={(ids) => submitTriageFromLauncher(active.tabId, ids)}
        />
      )}
      {active?.kind === 'research' && (
        <ResearchView tab={active} run={run} onRerun={() => runResearch(active.tabId, active.id)} />
      )}
      {active?.kind === 'triage' && (
        <TriageView
          tab={active}
          run={run}
          onRerun={() => runTriage(active.tabId, active.ids)}
          onSelect={openResearch}
        />
      )}
      {active?.kind === 'settings' && (
        <SettingsView
          settings={settings}
          onSave={(s) => {
            settingsRef.current = s
            setSettings(s)
            window.cveworkbench.setSettings(s)
          }}
        />
      )}
    </div>
  )
}
