export type AgentEvent = { event: string; data: any }

/** Incremental parser for text/event-stream bodies; safe across chunk boundaries. */
export function createSseParser(onEvent: (ev: AgentEvent) => void): (chunk: string) => void {
  let buffer = ''
  // Holds back a trailing lone '\r' across chunk boundaries so a CRLF pair
  // split between chunks isn't normalized early (which would turn the '\r'
  // into '\n' before the following chunk's leading '\n' arrives, producing a
  // spurious extra blank line and losing the event boundary). Standard
  // EventSource-spec approach.
  let pendingCr = false
  return (chunk: string) => {
    let raw = (pendingCr ? '\r' : '') + chunk
    pendingCr = raw.endsWith('\r')
    if (pendingCr) raw = raw.slice(0, -1)
    // Normalize line endings so CRLF (sse-starlette's actual output), bare CR,
    // and bare LF are all handled uniformly. Normalizing the whole concatenated
    // buffer (rather than the incoming chunk alone) avoids mis-parsing when a
    // CRLF pair is split across two chunk boundaries.
    buffer = (buffer + raw).replace(/\r\n/g, '\n').replace(/\r/g, '\n')
    let sep: number
    while ((sep = buffer.indexOf('\n\n')) >= 0) {
      const block = buffer.slice(0, sep)
      buffer = buffer.slice(sep + 2)
      let event = 'message'
      const dataLines: string[] = []
      for (const line of block.split('\n')) {
        if (line.startsWith('event:')) event = line.slice(6).trim()
        else if (line.startsWith('data:')) dataLines.push(line.slice(5).trim())
      }
      if (dataLines.length > 0) onEvent({ event, data: JSON.parse(dataLines.join('\n')) })
    }
  }
}
