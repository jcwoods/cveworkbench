import { app, BrowserWindow, ipcMain } from 'electron'
import Store from 'electron-store'
import { join } from 'node:path'

export type Settings = { host: string; port: number; tls: boolean; token: string }

const store = new Store<{ settings: Settings }>({
  defaults: { settings: { host: 'localhost', port: 8000, tls: false, token: '' } }
})

ipcMain.handle('settings:get', () => store.get('settings'))
ipcMain.handle('settings:set', (_event, settings: Settings) => {
  store.set('settings', settings)
})
// Registered now so the preload API is stable; implemented in the PDF export task.
ipcMain.handle('export-pdf', async () => ({ saved: false }))

function createWindow(): void {
  const win = new BrowserWindow({
    width: 1280,
    height: 860,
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
