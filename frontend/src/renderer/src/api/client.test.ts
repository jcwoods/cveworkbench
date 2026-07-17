import { afterEach, describe, expect, it, vi } from 'vitest'
import { streamResearch } from './client'
import type { Settings } from '../global'

const settings: Settings = { host: 'localhost', port: 8000, tls: false, token: 't' }

function fetchReturningReader(read: () => Promise<never>) {
  return vi.fn().mockResolvedValue({
    ok: true,
    status: 200,
    body: { getReader: () => ({ read }) }
  } as unknown as Response)
}

afterEach(() => vi.unstubAllGlobals())

describe('streamResearch mid-stream errors', () => {
  it('rethrows AbortError unchanged', async () => {
    vi.stubGlobal(
      'fetch',
      fetchReturningReader(() =>
        Promise.reject(new DOMException('The operation was aborted.', 'AbortError'))
      )
    )
    await expect(streamResearch('CVE-2024-3094', settings, () => {})).rejects.toMatchObject({
      name: 'AbortError'
    })
  })

  it('wraps transport failures with an actionable message', async () => {
    vi.stubGlobal(
      'fetch',
      fetchReturningReader(() => Promise.reject(new TypeError('network error')))
    )
    await expect(streamResearch('CVE-2024-3094', settings, () => {})).rejects.toThrow(
      /Connection to agent lost mid-stream/
    )
  })
})
