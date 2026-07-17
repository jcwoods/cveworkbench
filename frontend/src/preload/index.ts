import { contextBridge, ipcRenderer } from 'electron'

contextBridge.exposeInMainWorld('cveworkbench', {
  getSettings: () => ipcRenderer.invoke('settings:get'),
  setSettings: (settings: unknown) => ipcRenderer.invoke('settings:set', settings),
  exportPdf: (html: string, defaultName: string) =>
    ipcRenderer.invoke('export-pdf', html, defaultName),
  getTabs: () => ipcRenderer.invoke('tabs:get'),
  setTabs: (tabs: unknown[]) => ipcRenderer.invoke('tabs:set', tabs),
})
