import { describe, expect, it } from 'vitest'
import {
  TAB_TTL_MS,
  closeTab,
  createLauncherTab,
  createResearchTab,
  createTriageTab,
  deserializeTabs,
  findResearchTab,
  isExpired,
  serializeTabs,
  type Tab
} from './model'

const research = (id: string, completedAt?: number): Tab => {
  const tab = createResearchTab(id) as Extract<Tab, { kind: 'research' }>
  if (completedAt !== undefined) {
    return { ...tab, result: { markdown: `# ${id}`, toolCalls: [], completedAt } }
  }
  return tab
}

describe('closeTab', () => {
  it('activates the right neighbor when closing the active tab', () => {
    const tabs = [research('CVE-1'), research('CVE-2'), research('CVE-3')]
    const next = closeTab(tabs, tabs[1].tabId, tabs[1].tabId)
    expect(next.tabs.map((t) => t.title)).toEqual(['CVE-1', 'CVE-3'])
    expect(next.activeId).toBe(tabs[2].tabId)
  })

  it('activates the left neighbor when closing the active last tab', () => {
    const tabs = [research('CVE-1'), research('CVE-2')]
    const next = closeTab(tabs, tabs[1].tabId, tabs[1].tabId)
    expect(next.activeId).toBe(tabs[0].tabId)
  })

  it('keeps the active tab when closing an inactive one', () => {
    const tabs = [research('CVE-1'), research('CVE-2')]
    const next = closeTab(tabs, tabs[0].tabId, tabs[1].tabId)
    expect(next.activeId).toBe(tabs[0].tabId)
  })

  it('replaces the last remaining tab with a fresh launcher', () => {
    const tabs = [research('CVE-1')]
    const next = closeTab(tabs, tabs[0].tabId, tabs[0].tabId)
    expect(next.tabs).toHaveLength(1)
    expect(next.tabs[0].kind).toBe('launcher')
    expect(next.activeId).toBe(next.tabs[0].tabId)
  })
})

describe('isExpired', () => {
  it('is fresh at exactly the TTL and expired one ms after', () => {
    const now = 1_000_000_000_000
    expect(isExpired(now - TAB_TTL_MS, now)).toBe(false)
    expect(isExpired(now - TAB_TTL_MS - 1, now)).toBe(true)
  })

  it('treats missing completedAt as not expired', () => {
    expect(isExpired(undefined)).toBe(false)
  })
})

describe('persistence', () => {
  it('serializes only completed research/triage tabs and round-trips them', () => {
    const done = research('CVE-1', 123)
    const pending = research('CVE-2')
    const triageBase = createTriageTab(['CVE-1', 'CVE-3']) as Extract<Tab, { kind: 'triage' }>
    const triage: Tab = {
      ...triageBase,
      result: {
        rows: [{ id: 'CVE-1', priority: 'P0', reason: 'KEV' }],
        toolCalls: [{ phase: 'end', name: 'get_vulnerability', duration_ms: 12 }],
        completedAt: 456
      }
    }
    const persisted = serializeTabs([createLauncherTab(), done, pending, triage])
    expect(persisted).toHaveLength(2)
    const restored = deserializeTabs(JSON.parse(JSON.stringify(persisted)))
    expect(restored).toHaveLength(2)
    expect(restored[0].kind).toBe('research')
    expect(restored[0].kind === 'research' && restored[0].result?.markdown).toBe('# CVE-1')
    expect(restored[1].kind === 'triage' && restored[1].result?.rows[0].reason).toBe('KEV')
    expect(restored[1].kind === 'triage' && restored[1].result?.toolCalls[0].name).toBe('get_vulnerability')
    expect(restored[0].tabId).not.toBe(done.tabId) // fresh ids on restore
  })

  it('drops corrupt entries and tolerates non-arrays', () => {
    expect(deserializeTabs('garbage')).toEqual([])
    const restored = deserializeTabs([
      { kind: 'research', id: 'CVE-1', title: 'CVE-1', result: { markdown: '# ok', toolCalls: [], completedAt: 1 } },
      { kind: 'research', id: 42 },
      null,
      { kind: 'triage', ids: 'not-a-list', result: {} }
    ])
    expect(restored).toHaveLength(1)
  })

  it('filters malformed rows and tool calls inside otherwise-valid entries', () => {
    const restored = deserializeTabs([
      {
        kind: 'triage',
        ids: ['CVE-1'],
        title: 't',
        result: {
          rows: [{ bogus: true }, { id: 'CVE-1', priority: 'P1' }],
          toolCalls: [99, { phase: 'start', name: 'get_vulnerability', input: 'CVE-1' }],
          completedAt: 1
        }
      },
      {
        kind: 'research',
        id: 'CVE-2',
        title: 'CVE-2',
        result: { markdown: '# ok', toolCalls: [42, { phase: 'end', name: 'get_kev' }], completedAt: 1 }
      }
    ])
    expect(restored[0].kind === 'triage' && restored[0].result?.rows).toEqual([{ id: 'CVE-1', priority: 'P1' }])
    expect(restored[0].kind === 'triage' && restored[0].result?.toolCalls).toEqual([
      { phase: 'start', name: 'get_vulnerability', input: 'CVE-1' }
    ])
    expect(restored[1].kind === 'research' && restored[1].result?.toolCalls).toEqual([{ phase: 'end', name: 'get_kev' }])
  })
})

describe('helpers', () => {
  it('createTriageTab titles include the id count', () => {
    expect(createTriageTab(['a', 'b', 'c']).title).toContain('Triage (3)')
  })

  it('findResearchTab matches by vulnerability id', () => {
    const tabs = [research('CVE-1'), createLauncherTab()]
    expect(findResearchTab(tabs, 'CVE-1')?.tabId).toBe(tabs[0].tabId)
    expect(findResearchTab(tabs, 'CVE-9')).toBeUndefined()
  })
})
