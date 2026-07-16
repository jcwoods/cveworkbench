export type AgentEvent = { event: string; data: any }

/** Incremental parser for text/event-stream bodies; safe across chunk boundaries. */
export function createSseParser(onEvent: (ev: AgentEvent) => void): (chunk: string) => void {
  let buffer = ''
  return (chunk: string) => {
    buffer += chunk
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
