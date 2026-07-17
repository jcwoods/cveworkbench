export type Settings = {
  host: string
  port: number
  tls: boolean
  token: string
  modelTier: 'high' | 'medium' | 'low'
}

declare global {
  interface Window {
    cveworkbench: {
      getSettings(): Promise<Settings>
      setSettings(settings: Settings): Promise<void>
      exportPdf(html: string, defaultName: string): Promise<{ saved: boolean; filePath?: string }>
      getTabs(): Promise<unknown>
      setTabs(tabs: unknown[]): Promise<void>
    }
  }
}
