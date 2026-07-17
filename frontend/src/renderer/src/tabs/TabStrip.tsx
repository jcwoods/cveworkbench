import type { Tab } from './model'

export default function TabStrip({
  tabs,
  activeId,
  running,
  onSelect,
  onClose,
  onNew,
  onSettings
}: {
  tabs: Tab[]
  activeId: string
  running: Record<string, boolean>
  onSelect: (tabId: string) => void
  onClose: (tabId: string) => void
  onNew: () => void
  onSettings: () => void
}) {
  return (
    <div className="tabstrip">
      {tabs.map((t) => (
        <div
          key={t.tabId}
          className={`tab ${t.tabId === activeId ? 'active' : ''}`}
          onClick={() => onSelect(t.tabId)}
          title={t.title}
        >
          {running[t.tabId] && <span className="tab-running">●</span>}
          <span className="tab-title">{t.title}</span>
          <button
            className="tab-close"
            aria-label={`Close ${t.title}`}
            onClick={(e) => {
              e.stopPropagation()
              onClose(t.tabId)
            }}
          >
            ×
          </button>
        </div>
      ))}
      <button className="tab-new" aria-label="New tab" onClick={onNew}>
        +
      </button>
      <span className="tabstrip-spacer" />
      <button className="tab-gear" aria-label="Settings" onClick={onSettings}>
        ⚙
      </button>
    </div>
  )
}
