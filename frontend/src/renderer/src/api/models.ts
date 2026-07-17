import type { Settings } from '../global'

export const MODEL_TIERS = {
  high: { label: 'High Cost (Claude Sonnet 4.5)', model: 'anthropic/claude-sonnet-4.5' },
  medium: { label: 'Medium Cost (Google Gemini 2.5 Pro)', model: 'google/gemini-2.5-pro' },
  low: { label: 'Low Cost (DeepSeek-R1)', model: 'deepseek/deepseek-r1' }
} as const

export type ModelTier = keyof typeof MODEL_TIERS

export function modelForSettings(settings: Settings): string {
  const tier: ModelTier = settings.modelTier in MODEL_TIERS ? settings.modelTier : 'high'
  return MODEL_TIERS[tier].model
}
