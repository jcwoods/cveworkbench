import { describe, expect, it } from 'vitest'
import type { Settings } from '../global'
import { MODEL_TIERS, modelForSettings } from './models'

const base: Settings = { host: 'h', port: 1, tls: false, token: '', modelTier: 'high' }

describe('MODEL_TIERS', () => {
  it('has the exact labels and OpenRouter model ids', () => {
    expect(MODEL_TIERS.high).toEqual({ label: 'High Cost (Claude Sonnet 4.5)', model: 'anthropic/claude-sonnet-4.5' })
    expect(MODEL_TIERS.medium).toEqual({ label: 'Medium Cost (Google Gemini 1.5 Pro)', model: 'google/gemini-pro-1.5' })
    expect(MODEL_TIERS.low).toEqual({ label: 'Low Cost (DeepSeek-R1)', model: 'deepseek/deepseek-r1' })
  })
})

describe('modelForSettings', () => {
  it('maps the tier and defaults missing/unknown tiers to high', () => {
    expect(modelForSettings({ ...base, modelTier: 'low' })).toBe('deepseek/deepseek-r1')
    expect(modelForSettings({ ...base, modelTier: undefined as unknown as Settings['modelTier'] })).toBe(
      'anthropic/claude-sonnet-4.5'
    )
  })
})
