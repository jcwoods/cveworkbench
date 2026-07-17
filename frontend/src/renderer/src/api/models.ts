import type { Settings } from '../global'

export const MODEL_TIERS = {
  high: { label: 'High Cost (Claude 3.5 Sonnet)', model: 'anthropic/claude-3.5-sonnet' },
  medium: { label: 'Medium Cost (Google Gemini 1.5 Pro)', model: 'google/gemini-pro-1.5' },
  low: { label: 'Low Cost (DeepSeek-R1)', model: 'deepseek/deepseek-r1' }
} as const

export type ModelTier = keyof typeof MODEL_TIERS

export function modelForSettings(settings: Settings): string {
  const tier: ModelTier = settings.modelTier in MODEL_TIERS ? settings.modelTier : 'high'
  return MODEL_TIERS[tier].model
}
