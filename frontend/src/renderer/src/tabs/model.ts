export const TAB_TTL_MS = 24 * 60 * 60 * 1000

export type ToolCall = { phase: string; name: string; duration_ms?: number; input?: string }

export type TriageRowData = {
  id: string
  priority?: string
  vendor?: string
  product?: string
  versions?: string[]
  summary?: string
  desc?: string
  reason?: string
  error?: string
}

export type ResearchResult = { markdown: string; toolCalls: ToolCall[]; completedAt: number }
export type TriageResult = { rows: TriageRowData[]; toolCalls: ToolCall[]; completedAt: number }

export type Tab =
  | { tabId: string; kind: 'launcher'; title: string }
  | { tabId: string; kind: 'settings'; title: string }
  | { tabId: string; kind: 'research'; title: string; id: string; result?: ResearchResult }
  | { tabId: string; kind: 'triage'; title: string; ids: string[]; result?: TriageResult }

export type PersistedTab =
  | { kind: 'research'; title: string; id: string; result: ResearchResult }
  | { kind: 'triage'; title: string; ids: string[]; result: TriageResult }

export function newTabId(): string {
  return globalThis.crypto?.randomUUID?.() ?? Math.random().toString(36).slice(2)
}

export function createLauncherTab(): Tab {
  return { tabId: newTabId(), kind: 'launcher', title: 'New Tab' }
}

export function createSettingsTab(): Tab {
  return { tabId: newTabId(), kind: 'settings', title: 'Settings' }
}

export function createResearchTab(id: string): Tab {
  return { tabId: newTabId(), kind: 'research', title: id, id }
}

export function createTriageTab(ids: string[], now: number = Date.now()): Tab {
  const hhmm = new Date(now).toTimeString().slice(0, 5)
  return { tabId: newTabId(), kind: 'triage', title: `Triage (${ids.length}) ${hhmm}`, ids }
}

export function isExpired(completedAt: number | undefined, now: number = Date.now()): boolean {
  return completedAt !== undefined && now - completedAt > TAB_TTL_MS
}

export function findResearchTab(tabs: Tab[], id: string): Tab | undefined {
  return tabs.find((t) => t.kind === 'research' && t.id === id)
}

export function closeTab(
  tabs: Tab[],
  activeId: string,
  closingId: string
): { tabs: Tab[]; activeId: string } {
  const index = tabs.findIndex((t) => t.tabId === closingId)
  if (index === -1) return { tabs, activeId }
  const remaining = tabs.filter((t) => t.tabId !== closingId)
  if (remaining.length === 0) {
    const launcher = createLauncherTab()
    return { tabs: [launcher], activeId: launcher.tabId }
  }
  if (closingId !== activeId) return { tabs: remaining, activeId }
  const neighbor = remaining[Math.min(index, remaining.length - 1)]
  return { tabs: remaining, activeId: neighbor.tabId }
}

export function serializeTabs(tabs: Tab[]): PersistedTab[] {
  const out: PersistedTab[] = []
  for (const t of tabs) {
    if (t.kind === 'research' && t.result) {
      out.push({ kind: 'research', title: t.title, id: t.id, result: t.result })
    } else if (t.kind === 'triage' && t.result) {
      out.push({ kind: 'triage', title: t.title, ids: t.ids, result: t.result })
    }
  }
  return out
}

export function deserializeTabs(raw: unknown): Tab[] {
  if (!Array.isArray(raw)) return []
  const tabs: Tab[] = []
  for (const entry of raw) {
    const tab = deserializeOne(entry)
    if (tab) tabs.push(tab)
    else console.warn('dropping corrupt persisted tab', entry)
  }
  return tabs
}

function sanitizeRows(rows: unknown[]): TriageRowData[] {
  return rows.filter(
    (r): r is TriageRowData => typeof (r as TriageRowData)?.id === 'string'
  )
}

function sanitizeToolCalls(calls: unknown[]): ToolCall[] {
  return calls.filter(
    (c): c is ToolCall =>
      typeof (c as ToolCall)?.phase === 'string' && typeof (c as ToolCall)?.name === 'string'
  )
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function deserializeOne(entry: any): Tab | null {
  try {
    if (
      entry?.kind === 'research' &&
      typeof entry.id === 'string' &&
      typeof entry.result?.markdown === 'string' &&
      typeof entry.result?.completedAt === 'number'
    ) {
      return {
        tabId: newTabId(),
        kind: 'research',
        title: String(entry.title ?? entry.id),
        id: entry.id,
        result: {
          markdown: entry.result.markdown,
          toolCalls: Array.isArray(entry.result.toolCalls) ? sanitizeToolCalls(entry.result.toolCalls) : [],
          completedAt: entry.result.completedAt
        }
      }
    }
    if (
      entry?.kind === 'triage' &&
      Array.isArray(entry.ids) &&
      Array.isArray(entry.result?.rows) &&
      typeof entry.result?.completedAt === 'number'
    ) {
      return {
        tabId: newTabId(),
        kind: 'triage',
        title: String(entry.title ?? 'Triage'),
        ids: entry.ids.map(String),
        result: {
          rows: sanitizeRows(entry.result.rows),
          toolCalls: Array.isArray(entry.result.toolCalls) ? sanitizeToolCalls(entry.result.toolCalls) : [],
          completedAt: entry.result.completedAt
        }
      }
    }
    return null
  } catch {
    return null
  }
}
