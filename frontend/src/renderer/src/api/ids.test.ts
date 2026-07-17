import { describe, expect, it } from 'vitest'
import { isValidId, parseIdList } from './ids'

describe('parseIdList', () => {
  it('accepts CVE and GHSA ids, one per line', () => {
    const { valid, invalid } = parseIdList('CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\n')
    expect(valid).toEqual(['CVE-2021-44228', 'ghsa-jfh8-c2jp-5v3q'])
    expect(invalid).toEqual([])
  })

  it('ignores blank lines and duplicates, flags garbage', () => {
    const { valid, invalid } = parseIdList('cve-2021-44228\n\nCVE-2021-44228\nnot-an-id\n')
    expect(valid).toEqual(['CVE-2021-44228'])
    expect(invalid).toEqual(['not-an-id'])
  })

  it('dedupes GHSA ids case-insensitively and outputs lowercase', () => {
    const { valid, invalid } = parseIdList('GHSA-JFH8-C2JP-5V3Q\nghsa-jfh8-c2jp-5v3q\n')
    expect(valid).toEqual(['ghsa-jfh8-c2jp-5v3q'])
    expect(invalid).toEqual([])
  })
})

describe('isValidId', () => {
  it('validates formats', () => {
    expect(isValidId('CVE-2024-3094')).toBe(true)
    expect(isValidId('GHSA-jfh8-c2jp-5v3q')).toBe(true)
    expect(isValidId('CVE-24-1')).toBe(false)
    expect(isValidId('GHSA-tooshort')).toBe(false)
  })
})
