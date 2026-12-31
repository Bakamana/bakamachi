import './scripts/build.mjs'
import http from 'node:http'
import { randomBytes, pbkdf2Sync, createHash } from 'node:crypto'
import { existsSync, readFileSync, mkdirSync } from 'node:fs'
import { readFile, writeFile, rename, rm } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = dirname(fileURLToPath(import.meta.url))

// Подгрузка локального .env (если файл присутствует)
const envFile = resolve(root, '.env')
if (existsSync(envFile)) {
  for (const line of readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#') || !trimmed.includes('=')) continue
    const eq = trimmed.indexOf('=')
    const key = trimmed.slice(0, eq).trim()
    const val = trimmed.slice(eq + 1).trim().replace(/^(['"])(.*)\1$/, '$2')
    if (key && process.env[key] === undefined && val !== '') {
      process.env[key] = val
    }
  }
}

const { default: worker } = await import('./dist/server/index.js')

const dataDir = resolve(root, 'data')
const objectsDir = resolve(dataDir, 'objects')
const dbPath = resolve(dataDir, 'db.json')
mkdirSync(objectsDir, { recursive: true })

function objectFilePath(storageKey) {
  const digest = createHash('sha256').update(storageKey).digest('hex')
  return resolve(objectsDir, digest + '.bin')
}

let writeChain = Promise.resolve()
const persistAdapter = {
  async loadState() {
    if (!existsSync(dbPath)) return null
    try {
      return JSON.parse(await readFile(dbPath, 'utf8'))
    } catch {
      return null
    }
  },
  async saveState(state) {
    const snapshot = JSON.stringify(state)
    writeChain = writeChain.then(async () => {
      const tmp = `${dbPath}.tmp`
      await writeFile(tmp, snapshot, 'utf8')
      await rename(tmp, dbPath)
    })
    return writeChain
  },
  async putObject(storageKey, bytes) {
    await writeFile(objectFilePath(storageKey), Buffer.from(bytes))
  },
  async getObject(storageKey) {
    const p = objectFilePath(storageKey)
    if (!existsSync(p)) return null
    return new Uint8Array(await readFile(p))
  },
  async deleteObject(storageKey) {
    const p = objectFilePath(storageKey)
    await rm(p, { force: true }).catch(() => null)
  }
}

const salt = randomBytes(24)
const password = process.env.BAKAMACHI_PASSWORD || randomBytes(9).toString('base64url')
const passwordRecord =
  process.env.TEAM_PASSWORD_RECORD ||
  `${salt.toString('base64')}.${pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('base64')}`

const port = Number(process.env.PORT) || 4173
const host = process.env.HOST || '127.0.0.1'

const env = {
  TEAM_PASSWORD_RECORD: passwordRecord,
  SESSION_SECRET: process.env.SESSION_SECRET || '',
  SUPABASE_URL: process.env.SUPABASE_URL || '',
  SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
  SUPABASE_STORAGE_BUCKET: process.env.SUPABASE_STORAGE_BUCKET || 'bakamachi',
  S3_ENDPOINT: process.env.S3_ENDPOINT || '',
  S3_REGION: process.env.S3_REGION || 'auto',
  S3_BUCKET: process.env.S3_BUCKET || 'bakamachi',
  S3_ACCESS_KEY_ID: process.env.S3_ACCESS_KEY_ID || '',
  S3_SECRET_ACCESS_KEY: process.env.S3_SECRET_ACCESS_KEY || '',
  PERSIST_ADAPTER: persistAdapter
}

const server = http.createServer(async (req, res) => {
  const abortCtrl = new AbortController()
  req.on('close', () => abortCtrl.abort())

  try {
    const chunks = []
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      for await (const chunk of req) chunks.push(chunk)
    }
    const body = chunks.length ? Buffer.concat(chunks) : undefined
    const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim()
    const reqHost = String(req.headers['x-forwarded-host'] || req.headers.host || `${host}:${port}`).split(',')[0].trim()
    const requestUrl = `${proto}://${reqHost}${req.url}`
    const response = await worker.fetch(
      new Request(requestUrl, {
        method: req.method,
        headers: req.headers,
        body,
        signal: abortCtrl.signal
      }),
      env
    )

    const outHeaders = {}
    response.headers.forEach((value, key) => {
      outHeaders[key] = value
    })
    res.writeHead(response.status, outHeaders)

    if (response.headers.get('content-type')?.includes('text/event-stream') && response.body) {
      res.flushHeaders?.()
      const reader = response.body.getReader()
      try {
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          res.write(Buffer.from(value))
        }
      } catch {
        // Клиент закрыл SSE-соединение
      } finally {
        try { reader.releaseLock() } catch {}
        res.end()
      }
      return
    }

    res.end(Buffer.from(await response.arrayBuffer()))
  } catch {
    if (!res.headersSent) res.writeHead(500)
    res.end()
  }
})

server.listen(port, host, () => {
  const cloudMode = env.SUPABASE_URL && env.SUPABASE_SERVICE_ROLE_KEY ? 'Supabase Cloud PostgreSQL + Storage' : 'Серверное хранилище (./data + Realtime SSE)'
  const displayHost = host === '0.0.0.0' ? '127.0.0.1' : host
  console.log(`http://${displayHost}:${port}`)
  console.log(`Режим хранилища: ${cloudMode}`)
  if (!process.env.BAKAMACHI_PASSWORD && !process.env.TEAM_PASSWORD_RECORD) {
    console.log('Пароль для локального входа: ' + password)
  }
})
