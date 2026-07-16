import { describe, expect, it } from 'vitest'
import { createSseParser, type AgentEvent } from './sse'

describe('createSseParser', () => {
  it('parses complete events', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: token\ndata: {"text": "Hello"}\n\n')
    expect(events).toEqual([{ event: 'token', data: { text: 'Hello' } }])
  })

  it('handles events split across chunks', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: result\ndata: {"mark')
    expect(events).toHaveLength(0)
    feed('down": "# Hi"}\n\n')
    expect(events).toEqual([{ event: 'result', data: { markdown: '# Hi' } }])
  })

  it('parses multiple events in one chunk', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: status\ndata: {"message":"a"}\n\nevent: status\ndata: {"message":"b"}\n\n')
    expect(events.map((e) => e.data.message)).toEqual(['a', 'b'])
  })

  it('parses CRLF-separated events (sse-starlette format)', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: status\r\ndata: {"message":"analyzing"}\r\n\r\n')
    expect(events).toEqual([{ event: 'status', data: { message: 'analyzing' } }])
  })

  it('parses CRLF events split across chunks', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: result\r\ndata: {"mark')
    feed('down": "# Hi"}\r\n\r\n')
    expect(events).toEqual([{ event: 'result', data: { markdown: '# Hi' } }])
  })

  it('handles a CRLF pair split exactly between chunks', () => {
    const events: AgentEvent[] = []
    const feed = createSseParser((ev) => events.push(ev))
    feed('event: status\r')
    feed('\ndata: {"message":"ok"}\r\n\r\n')
    expect(events).toEqual([{ event: 'status', data: { message: 'ok' } }])
  })
})
