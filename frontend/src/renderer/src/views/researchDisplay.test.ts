import { describe, expect, it } from 'vitest'
import type { RunState } from '../App'
import type { ResearchResult, ToolCall } from '../tabs/model'
import { selectDisplay } from './ResearchView'

const baseRun = (): RunState => ({
  running: false,
  status: '',
  error: '',
  markdown: '',
  toolCalls: [],
  rows: []
})

const toolCall = (name: string): ToolCall => ({ phase: 'start', name })

describe('selectDisplay', () => {
  it('streaming: shows live partial markdown while running, no banner', () => {
    const run: RunState = { ...baseRun(), running: true, markdown: '# partial', toolCalls: [toolCall('search')] }
    const result: ResearchResult | undefined = undefined

    const display = selectDisplay(run, result)

    expect(display.markdown).toBe('# partial')
    expect(display.toolCalls).toEqual([toolCall('search')])
    expect(display.showStale).toBe(false)
  })

  it('failure with cache: partial markdown plus error falls back to cached result with stale banner', () => {
    const run: RunState = {
      ...baseRun(),
      running: false,
      error: 'network lost',
      markdown: '# partial fragment',
      toolCalls: [toolCall('search')]
    }
    const result: ResearchResult = {
      markdown: '# complete cached report',
      toolCalls: [toolCall('search'), toolCall('fetch')],
      completedAt: 123
    }

    const display = selectDisplay(run, result)

    expect(display.markdown).toBe('# complete cached report')
    expect(display.toolCalls).toEqual([toolCall('search'), toolCall('fetch')])
    expect(display.showStale).toBe(true)
  })

  it('failure without cache: shows nothing but the error, no banner', () => {
    const run: RunState = { ...baseRun(), running: false, error: 'boom', markdown: '' }
    const result: ResearchResult | undefined = undefined

    const display = selectDisplay(run, result)

    expect(display.markdown).toBe('')
    expect(display.toolCalls).toEqual([])
    expect(display.showStale).toBe(false)
  })

  it('completed fresh run: shows freshly streamed markdown, no banner', () => {
    const run: RunState = { ...baseRun(), running: false, error: '', markdown: '# fresh result', toolCalls: [toolCall('search')] }
    const result: ResearchResult = {
      markdown: '# stale cached report',
      toolCalls: [toolCall('search')],
      completedAt: 100
    }

    const display = selectDisplay(run, result)

    expect(display.markdown).toBe('# fresh result')
    expect(display.toolCalls).toEqual([toolCall('search')])
    expect(display.showStale).toBe(false)
  })
})
