import { app, BrowserWindow, dialog, ipcMain } from 'electron'
import Store from 'electron-store'
import { join } from 'node:path'
import { writeFile } from 'node:fs/promises'
import appIcon from '../../resources/icon.png?asset'

export type Settings = {
  host: string
  port: number
  tls: boolean
  token: string
  modelTier: 'high' | 'medium' | 'low'
}

const store = new Store<{ settings: Settings; tabs: unknown[] }>({
  defaults: {
    settings: { host: 'localhost', port: 8000, tls: false, token: '', modelTier: 'high' },
    tabs: []
  }
})

ipcMain.handle('settings:get', () => store.get('settings'))
ipcMain.handle('settings:set', (_event, settings: Settings) => {
  store.set('settings', settings)
})
ipcMain.handle('tabs:get', () => store.get('tabs'))
ipcMain.handle('tabs:set', (_event, tabs: unknown[]) => {
  store.set('tabs', tabs)
})
ipcMain.handle('export-pdf', async (_event, html: string, defaultName: string) => {
  const { canceled, filePath } = await dialog.showSaveDialog({
    defaultPath: defaultName,
    filters: [{ name: 'PDF', extensions: ['pdf'] }]
  })
  if (canceled || !filePath) return { saved: false }
  const win = new BrowserWindow({ show: false })
  try {
    await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html))
    const pdf = await win.webContents.printToPDF({
      printBackground: true,
      margins: { marginType: 'custom', top: 48, bottom: 48, left: 48, right: 48 }
    })
    await writeFile(filePath, pdf)
    return { saved: true, filePath }
  } finally {
    win.destroy()
  }
})

function createWindow(): void {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
    icon: appIcon,
    webPreferences: { preload: join(__dirname, '../preload/index.mjs'), sandbox: false }
  })
  if (process.env.ELECTRON_RENDERER_URL) {
    win.loadURL(process.env.ELECTRON_RENDERER_URL)
  } else {
    win.loadFile(join(__dirname, '../renderer/index.html'))
  }
}

app.whenReady().then(() => {
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
