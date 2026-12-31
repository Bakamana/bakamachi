// ============================================================================
// worker/store.js · Облачный репозиторий БД (Supabase / PostgreSQL + S3 /
// Supabase Storage + встроенный персистентный движок для локального режима)
// ============================================================================

import { createPresignedParams, STAGE_POINTS } from './auth.js'

const enc = new TextEncoder()

export const MIME_BY_EXT = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  txt: 'text/plain',
  zip: 'application/zip'
}

export const COVER_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp'])
export const MAX_COVER_BYTES = 8 * 1024 * 1024
export const MAX_FILE_BYTES = 50 * 1024 * 1024

export function seedUuid(group, num) {
  const g = String(group).padStart(4, '0')
  const n = String(num).padStart(12, '0')
  return `00000000-0000-4000-${g}-${n}`
}

export function isoDay(offsetDays = 0) {
  const d = new Date()
  d.setDate(d.getDate() + offsetDays)
  return [
    d.getFullYear(),
    String(d.getMonth() + 1).padStart(2, '0'),
    String(d.getDate()).padStart(2, '0')
  ].join('-')
}

// Нормализация URL источника для глобального антидубля (СТ-08, НФТ-08)
export function normalizeSourceUrl(raw) {
  if (raw === undefined || raw === null) return { url: null, norm: null }
  const trimmed = String(raw).trim()
  if (!trimmed) return { url: null, norm: null }
  if (trimmed.length > 512) throw new Error('Ссылка слишком длинная (максимум 512 символов)')
  let parsed
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error('Укажите корректную ссылку http или https')
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Допустимы только ссылки с протоколом http или https')
  }
  parsed.hash = ''
  const cleanUrl = parsed.href.replace(/\/$/, '')

  const normUrl = new URL(cleanUrl)
  normUrl.protocol = normUrl.protocol.toLowerCase()
  normUrl.hostname = normUrl.hostname.toLowerCase().replace(/^www\./, '')
  if ((normUrl.protocol === 'http:' && normUrl.port === '80') || (normUrl.protocol === 'https:' && normUrl.port === '443')) {
    normUrl.port = ''
  }
  const keptParams = []
  for (const [k, v] of normUrl.searchParams.entries()) {
    const lk = k.toLowerCase()
    if (lk.startsWith('utm_') || lk === 'fbclid' || lk === 'yclid' || lk === 'ref') continue
    keptParams.push([lk, v])
  }
  keptParams.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
  normUrl.search = ''
  for (const [k, v] of keptParams) normUrl.searchParams.append(k, v)
  const norm = `${normUrl.hostname}${normUrl.pathname.replace(/\/+$/, '')}${normUrl.search}`
  return { url: cleanUrl, norm }
}

// Проверка сигнатур файлов (магических байт · СТ-06, СТ-09, НФТ-10)
export function isEncryptedEnvelope(bytes) {
  if (!bytes || bytes.byteLength < 52) return false
  const magic = 'BAKAENC1'
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== magic.charCodeAt(i)) return false
  }
  return true
}

export function verifyFileSignature(bytes, ext, allowEncrypted = true) {
  if (!bytes || !bytes.byteLength) return { ok: false, reason: 'Файл пустой (0 байт)' }
  if (allowEncrypted && isEncryptedEnvelope(bytes)) return { ok: true, encrypted: true }
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)

  if (ext === 'zip') {
    if (u8.byteLength < 4) return { ok: false, reason: 'Повреждённый ZIP-архив' }
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength)
    if (dv.getUint32(0, false) !== 0x504b0304) {
      return { ok: false, reason: 'Неверная сигнатура ZIP (ожидается 0x504b0304)' }
    }
    return { ok: true }
  }
  if (ext === 'png') {
    const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
    if (u8.byteLength < 8 || !sig.every((b, idx) => u8[idx] === b)) {
      return { ok: false, reason: 'Файл не является корректным изображением PNG' }
    }
    return { ok: true }
  }
  if (ext === 'jpg' || ext === 'jpeg') {
    if (u8.byteLength < 3 || u8[0] !== 0xff || u8[1] !== 0xd8 || u8[2] !== 0xff) {
      return { ok: false, reason: 'Файл не является корректным изображением JPEG' }
    }
    return { ok: true }
  }
  if (ext === 'webp') {
    const riff = u8.byteLength >= 12 &&
      u8[0] === 0x52 && u8[1] === 0x49 && u8[2] === 0x46 && u8[3] === 0x46 &&
      u8[8] === 0x57 && u8[9] === 0x45 && u8[10] === 0x42 && u8[11] === 0x50
    if (!riff) return { ok: false, reason: 'Файл не является корректным изображением WebP' }
    return { ok: true }
  }
  if (ext === 'txt') {
    const checkLen = Math.min(u8.byteLength, 4096)
    for (let i = 0; i < checkLen; i++) {
      if (u8[i] === 0) return { ok: false, reason: 'Текстовый файл содержит бинарные данные' }
    }
    return { ok: true }
  }
  return { ok: false, reason: 'Неподдерживаемый формат файла' }
}

export function validateUploadMetadata({ fileName, mimeType, sizeBytes, stageIndex, isCover = false }) {
  if (typeof fileName !== 'string' || !fileName.includes('.') || fileName.length > 180 || /[<>/\\:\x00-\x1f]/.test(fileName)) {
    return { ok: false, reason: 'Недопустимое имя файла' }
  }
  const ext = fileName.split('.').pop().toLowerCase()
  const expectedMime = MIME_BY_EXT[ext]
  if (!expectedMime) return { ok: false, reason: 'Поддерживаются только PNG, JPG, WebP, TXT и ZIP' }
  if (isCover && !COVER_MIMES.has(expectedMime)) {
    return { ok: false, reason: 'Для обложки допустимы только форматы JPG, PNG или WebP' }
  }
  const normalizedMime = mimeType === 'application/x-zip-compressed' && ext === 'zip' ? 'application/zip' : mimeType
  if (normalizedMime && normalizedMime !== expectedMime && !(ext === 'txt' && normalizedMime.startsWith('text/plain'))) {
    return { ok: false, reason: 'MIME-тип файла не соответствует расширению' }
  }
  const size = Number(sizeBytes)
  if (!Number.isFinite(size) || size <= 0) {
    return { ok: false, reason: 'Файл не должен быть пустым' }
  }
  const limit = isCover ? MAX_COVER_BYTES : MAX_FILE_BYTES
  if (size > limit) {
    return { ok: false, reason: `Размер файла превышает лимит (${Math.round(limit / 1048576)} МБ)` }
  }
  if (!isCover) {
    if (!Number.isInteger(stageIndex) || stageIndex < 0 || stageIndex > 4) {
      return { ok: false, reason: 'Некорректный этап загрузки' }
    }
    if (ext === 'txt' && stageIndex !== 2) {
      return { ok: false, reason: 'Файлы .txt можно загружать только на этап «Перевод»' }
    }
  }
  return { ok: true, ext, mimeType: expectedMime, sizeBytes: size }
}

export async function sha256Hex(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const digest = await crypto.subtle.digest('SHA-256', buf)
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('')
}

export function phashSimilarity(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== 64 || b.length !== 64) return 0
  let same = 0
  for (let i = 0; i < 64; i++) if (a[i] === b[i]) same++
  return same / 64
}

export async function gzipCompress(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const stream = new Blob([u8]).stream().pipeThrough(new CompressionStream('gzip'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

export async function gzipDecompress(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  if (u8.byteLength >= 2 && u8[0] === 0x1f && u8[1] === 0x8b) {
    const stream = new Blob([u8]).stream().pipeThrough(new DecompressionStream('gzip'))
    return new Uint8Array(await new Response(stream).arrayBuffer())
  }
  return u8
}

// Формирование начального состояния (407 глав, 10 участников, файлы, комментарии, события)
export function createInitialSeed() {
  const nowIso = new Date().toISOString()
  const titleId = seedUuid(8001, 1)
  const titles = [
    {
      id: titleId,
      name: 'Даже попав в историю о привидениях, придётся идти на работу',
      cover_url: null,
      cover_storage_key: null,
      cover_updated_by: null,
      cover_updated_at: null,
      created_at: nowIso
    }
  ]

  const memberDefs = [
    ['Виолетта', ['admin', 'translator'], 1840],
    ['Оксана', ['admin'], 840],
    ['Леонид', ['publisher'], 1520],
    ['Ванесса', ['translator'], 1660],
    ['Августина', ['translator'], 1390],
    ['Лидия', ['cleaner', 'typesetter'], 1750],
    ['Роза', ['cleaner', 'typesetter'], 1450],
    ['Злата', ['cleaner', 'typesetter'], 1370],
    ['Савелий', ['scout'], 930],
    ['Вероника', ['scout'], 1120]
  ]

  const members = memberDefs.map(([display_name, roles, xp], idx) => ({
    id: seedUuid(8002, idx + 1),
    display_name,
    roles,
    xp,
    is_active: true,
    created_at: nowIso
  }))

  const chapters = []
  const files = []
  const stepPrefixes = ['Скан', 'Клин', 'Перевод', 'Вёрстка']

  for (let n = 407; n >= 1; n--) {
    const k = n - 365
    const stage = k > 40 ? 0 : k > 37 ? 1 : k > 35 ? 2 : k === 35 ? 3 : 4
    const peopleIdx = [
      8 + ((k + 600) % 2),
      5 + ((k + 600) % 3),
      [3, 4, 0][(k + 600) % 3],
      5 + ((k + 601) % 3),
      2
    ]
    const ready = [
      stage > 0,
      stage > 1 || k === 40,
      stage > 1 || k === 39,
      stage > 2,
      stage > 3
    ]
    const paid_stages = []
    const chapterId = seedUuid(8003, n)
    const dueDate = isoDay(k - 35)
    const fileDateIso = new Date(`${isoDay(Math.min(0, k - 35))}T12:00:00Z`).toISOString()

    for (let j = 0; j < 4; j++) {
      if (ready[j]) {
        paid_stages.push(j)
        const isTxt = j === 2
        const fileName = `${stepPrefixes[j]}_${n}${isTxt ? '.txt' : '.png'}`
        files.push({
          id: seedUuid(8004, n * 10 + j),
          chapter_id: chapterId,
          stage_index: j,
          uploaded_by: members[peopleIdx[j]].id,
          file_name: fileName,
          storage_key: `seed/${n}/${j}_${fileName}`,
          mime_type: isTxt ? 'text/plain' : 'image/png',
          size_bytes: isTxt ? 168 : 24576,
          saved_bytes: stage === 4 && j < 3 ? (isTxt ? 44 : 4096) : 0,
          is_archived: stage === 4 && j < 3,
          sha256: null,
          phash: null,
          created_at: fileDateIso
        })
      }
    }
    if (stage === 4) paid_stages.push(4)

    chapters.push({
      id: chapterId,
      title_id: titleId,
      number: n,
      stage,
      due_date: dueDate,
      source_url: null,
      source_url_norm: null,
      clean_ready: ready[1],
      translation_ready: ready[2],
      scout_id: members[peopleIdx[0]].id,
      cleaner_id: members[peopleIdx[1]].id,
      translator_id: members[peopleIdx[2]].id,
      typesetter_id: members[peopleIdx[3]].id,
      publisher_id: members[peopleIdx[4]].id,
      paid_stages,
      version: 1,
      updated_at: nowIso
    })
  }

  const ch405Id = seedUuid(8003, 405)
  const ch405CleanFileId = seedUuid(8004, 405 * 10 + 1)
  const cmt1Id = seedUuid(8005, 1)
  const comments = [
    {
      id: cmt1Id,
      chapter_id: ch405Id,
      file_id: ch405CleanFileId,
      author_id: members[6].id,
      parent_id: null,
      body: 'Клин страниц готов, сложные звуки на развороте оставила на отдельном слое.',
      is_edited: false,
      created_at: new Date(Date.now() - 5 * 60_000).toISOString(),
      updated_at: new Date(Date.now() - 5 * 60_000).toISOString()
    },
    {
      id: seedUuid(8005, 2),
      chapter_id: ch405Id,
      file_id: null,
      author_id: members[0].id,
      parent_id: cmt1Id,
      body: 'Отлично, сейчас дочитаю сверку перевода и глава уйдёт в тайпсет!',
      is_edited: false,
      created_at: new Date(Date.now() - 3 * 60_000).toISOString(),
      updated_at: new Date(Date.now() - 3 * 60_000).toISOString()
    }
  ]

  const eventSeeds = [
    [6, 6, 405, 'завершила клин главы 405 · +40 XP'],
    [17, 3, 404, 'загрузила перевод главы 404 · +50 XP'],
    [33, 8, 403, 'добавил исходники главы 403'],
    [48, 4, 402, 'завершила перевод главы 402 · Начат тайпсет'],
    [70, 2, 399, 'опубликовал главу 399 · +25 XP']
  ]
  const events = eventSeeds.map(([mins, memberIdx, chapNum, message], idx) => ({
    id: seedUuid(8006, idx + 1),
    title_id: titleId,
    chapter_id: seedUuid(8003, chapNum),
    actor_id: members[memberIdx].id,
    message,
    created_at: new Date(Date.now() - mins * 60_000).toISOString()
  }))

  return { titles, members, chapters, files, comments, events }
}

// AWS S3 / Cloudflare R2 SigV4 Presigned URL генератор (СТ-10)
async function hmacRaw(keyBytes, message) {
  const cryptoKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(message)))
}

async function hmacHex(keyBytes, message) {
  const sig = await hmacRaw(keyBytes, message)
  return Array.from(sig).map(b => b.toString(16).padStart(2, '0')).join('')
}

export async function createS3PresignedUrl({ method, storageKey, expiresSec = 900 }, env) {
  const endpoint = env.S3_ENDPOINT.replace(/\/$/, '')
  const region = env.S3_REGION || 'auto'
  const bucket = env.S3_BUCKET || 'bakamachi'
  const accessKey = env.S3_ACCESS_KEY_ID
  const secretKey = env.S3_SECRET_ACCESS_KEY

  const now = new Date()
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '')
  const dateStamp = amzDate.slice(0, 8)
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`

  const url = new URL(`${endpoint}/${bucket}/${storageKey.split('/').map(encodeURIComponent).join('/')}`)
  url.searchParams.set('X-Amz-Algorithm', 'AWS4-HMAC-SHA256')
  url.searchParams.set('X-Amz-Credential', `${accessKey}/${credentialScope}`)
  url.searchParams.set('X-Amz-Date', amzDate)
  url.searchParams.set('X-Amz-Expires', String(expiresSec))
  url.searchParams.set('X-Amz-SignedHeaders', 'host')

  const sortedParams = [...url.searchParams.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&')

  const canonicalRequest = [
    method.toUpperCase(),
    url.pathname,
    sortedParams,
    `host:${url.host}\n`,
    'host',
    'UNSIGNED-PAYLOAD'
  ].join('\n')

  const canonicalHash = await sha256Hex(enc.encode(canonicalRequest))
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, canonicalHash].join('\n')

  const kDate = await hmacRaw(enc.encode(`AWS4${secretKey}`), dateStamp)
  const kRegion = await hmacRaw(kDate, region)
  const kService = await hmacRaw(kRegion, 's3')
  const kSigning = await hmacRaw(kService, 'aws4_request')
  const signature = await hmacHex(kSigning, stringToSign)

  return `${url.origin}${url.pathname}?${sortedParams}&X-Amz-Signature=${signature}`
}

// ============================================================================
// 1. Встроенный реляционный + Object Storage адаптер (Local & Worker Fallback)
// ============================================================================

class EmbeddedCloudStore {
  constructor(env) {
    this.env = env
    this.persist = env?.PERSIST_ADAPTER || null
    this.state = null
    this.objects = new Map()
    this.readyPromise = null
  }

  async init() {
    if (this.state) return
    if (this.readyPromise) return this.readyPromise
    this.readyPromise = (async () => {
      if (this.persist?.loadState) {
        const loaded = await this.persist.loadState()
        if (loaded && Array.isArray(loaded.titles) && loaded.titles.length) {
          this.state = loaded
          return
        }
      }
      this.state = createInitialSeed()
      await this.flush()
    })()
    await this.readyPromise
  }

  async flush() {
    if (this.persist?.saveState && this.state) {
      await this.persist.saveState(this.state)
    }
  }

  async putObject(storageKey, bytes, meta = {}) {
    await this.init()
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
    if (this.persist?.putObject) {
      await this.persist.putObject(storageKey, u8, meta)
    } else {
      this.objects.set(storageKey, { bytes: u8, mimeType: meta.mimeType || 'application/octet-stream' })
    }
  }

  async getObject(storageKey) {
    await this.init()
    if (this.persist?.getObject) {
      return await this.persist.getObject(storageKey)
    }
    const entry = this.objects.get(storageKey)
    return entry ? entry.bytes : null
  }

  async deleteObject(storageKey) {
    if (!storageKey || storageKey.startsWith('seed/')) return
    await this.init()
    if (this.persist?.deleteObject) {
      await this.persist.deleteObject(storageKey)
    } else {
      this.objects.delete(storageKey)
    }
  }

  async createPresignedUploadUrl({ storageKey, mimeType, maxBytes }, origin) {
    if (this.env?.S3_ENDPOINT && this.env?.S3_ACCESS_KEY_ID && this.env?.S3_SECRET_ACCESS_KEY) {
      return {
        uploadUrl: await createS3PresignedUrl({ method: 'PUT', storageKey }, this.env),
        method: 'PUT',
        headers: { 'Content-Type': mimeType }
      }
    }
    const params = await createPresignedParams({ method: 'PUT', storageKey, mimeType, maxBytes }, this.env)
    const q = new URLSearchParams({
      exp: String(params.exp),
      sig: params.sig,
      mime: mimeType,
      max: String(maxBytes)
    })
    return {
      uploadUrl: `${origin}/api/storage/object/${encodeURIComponent(storageKey)}?${q.toString()}`,
      method: 'PUT',
      headers: { 'Content-Type': mimeType }
    }
  }

  async createPresignedDownloadUrl({ storageKey, fileName = '', mimeType = '' }, origin) {
    if (!storageKey.startsWith('seed/') && this.env?.S3_ENDPOINT && this.env?.S3_ACCESS_KEY_ID && this.env?.S3_SECRET_ACCESS_KEY) {
      return await createS3PresignedUrl({ method: 'GET', storageKey }, this.env)
    }
    const params = await createPresignedParams({ method: 'GET', storageKey, mimeType, maxBytes: 0 }, this.env)
    const q = new URLSearchParams({
      exp: String(params.exp),
      sig: params.sig
    })
    if (mimeType) q.set('mime', mimeType)
    if (fileName) q.set('name', fileName)
    return `${origin}/api/storage/object/${encodeURIComponent(storageKey)}?${q.toString()}`
  }

  async getBootstrap() {
    await this.init()
    return {
      mode: 'embedded-cloud',
      titles: this.state.titles,
      members: this.state.members,
      chapters: [...this.state.chapters].sort((a, b) => b.number - a.number),
      files: this.state.files,
      comments: [...this.state.comments].sort((a, b) => a.created_at.localeCompare(b.created_at)),
      events: [...this.state.events].slice(0, 150)
    }
  }

  async getTitles() {
    await this.init()
    return this.state.titles
  }

  async getTitle(id) {
    await this.init()
    return this.state.titles.find(t => t.id === id) || null
  }

  async createTitle(name) {
    await this.init()
    if (this.state.titles.some(t => t.name.toLowerCase() === name.toLowerCase())) {
      throw new Error('Тайтл с таким названием уже существует')
    }
    const title = {
      id: crypto.randomUUID(),
      name,
      cover_url: null,
      cover_storage_key: null,
      cover_updated_by: null,
      cover_updated_at: null,
      created_at: new Date().toISOString()
    }
    this.state.titles.push(title)
    await this.flush()
    return title
  }

  async updateTitle(id, patch) {
    await this.init()
    const title = this.state.titles.find(t => t.id === id)
    if (!title) return null
    if (patch.name !== undefined) {
      if (this.state.titles.some(t => t.id !== id && t.name.toLowerCase() === patch.name.toLowerCase())) {
        throw new Error('Тайтл с таким названием уже существует')
      }
    }
    Object.assign(title, patch)
    await this.flush()
    return title
  }

  async getMembers() {
    await this.init()
    return this.state.members
  }

  async getMember(id) {
    await this.init()
    return this.state.members.find(m => m.id === id) || null
  }

  async createMember({ display_name, roles, xp }) {
    await this.init()
    if (this.state.members.some(m => m.is_active && m.display_name.toLowerCase() === display_name.toLowerCase())) {
      throw new Error('Участник с таким именем уже существует')
    }
    const member = {
      id: crypto.randomUUID(),
      display_name,
      roles: [...new Set(roles)],
      xp,
      is_active: true,
      created_at: new Date().toISOString()
    }
    this.state.members.push(member)
    await this.flush()
    return member
  }

  async updateMember(id, patch) {
    await this.init()
    const member = this.state.members.find(m => m.id === id)
    if (!member) return null
    if (patch.display_name !== undefined) {
      if (this.state.members.some(m => m.id !== id && m.is_active && m.display_name.toLowerCase() === patch.display_name.toLowerCase())) {
        throw new Error('Участник с таким именем уже существует')
      }
    }
    Object.assign(member, patch)
    await this.flush()
    return member
  }

  async addMemberXp(id, delta) {
    await this.init()
    const member = this.state.members.find(m => m.id === id)
    if (!member) return null
    member.xp = Math.max(0, (member.xp || 0) + delta)
    await this.flush()
    return member
  }

  async getChapters(titleId = null) {
    await this.init()
    const list = titleId ? this.state.chapters.filter(c => c.title_id === titleId) : this.state.chapters
    return [...list].sort((a, b) => b.number - a.number)
  }

  async getChapter(id) {
    await this.init()
    return this.state.chapters.find(c => c.id === id) || null
  }

  async findChapterByNumber(titleId, number) {
    await this.init()
    return this.state.chapters.find(c => c.title_id === titleId && c.number === number) || null
  }

  async findChapterBySourceUrlNorm(norm, excludeId = null) {
    if (!norm) return null
    await this.init()
    return this.state.chapters.find(c => c.source_url_norm === norm && c.id !== excludeId) || null
  }

  async createChapter(data) {
    await this.init()
    const chapter = {
      id: crypto.randomUUID(),
      title_id: data.title_id,
      number: data.number,
      stage: data.stage ?? 0,
      due_date: data.due_date || isoDay(7),
      source_url: data.source_url || null,
      source_url_norm: data.source_url_norm || null,
      clean_ready: Boolean(data.clean_ready),
      translation_ready: Boolean(data.translation_ready),
      scout_id: data.scout_id || null,
      cleaner_id: data.cleaner_id || null,
      translator_id: data.translator_id || null,
      typesetter_id: data.typesetter_id || null,
      publisher_id: data.publisher_id || null,
      paid_stages: data.paid_stages || [],
      version: 1,
      updated_at: new Date().toISOString()
    }
    this.state.chapters.push(chapter)
    await this.flush()
    return chapter
  }

  // Атомарное обновление главы с оптимистичной блокировкой (СТ-16)
  async updateChapterOptimistic(id, expectedVersion, patch) {
    await this.init()
    const chapter = this.state.chapters.find(c => c.id === id)
    if (!chapter) return { notFound: true }
    if (expectedVersion !== undefined && expectedVersion !== null && Number(expectedVersion) !== chapter.version) {
      return { conflict: true, current: { ...chapter } }
    }
    Object.assign(chapter, patch, {
      version: chapter.version + 1,
      updated_at: new Date().toISOString()
    })
    await this.flush()
    return { chapter: { ...chapter } }
  }

  async bulkReassignChapters(updaterFn) {
    await this.init()
    const changed = []
    const now = new Date().toISOString()
    for (const ch of this.state.chapters) {
      if (updaterFn(ch)) {
        ch.version += 1
        ch.updated_at = now
        changed.push({ ...ch })
      }
    }
    if (changed.length) await this.flush()
    return changed
  }

  // Каскадное удаление главы, файлов в Object Storage и комментариев (СТ-12)
  async deleteChapter(id) {
    await this.init()
    const chapter = this.state.chapters.find(c => c.id === id)
    if (!chapter) return null
    const chFiles = this.state.files.filter(f => f.chapter_id === id)
    for (const f of chFiles) {
      await this.deleteObject(f.storage_key)
    }
    this.state.files = this.state.files.filter(f => f.chapter_id !== id)
    this.state.comments = this.state.comments.filter(cm => cm.chapter_id !== id)
    for (const ev of this.state.events) {
      if (ev.chapter_id === id) ev.chapter_id = null
    }
    this.state.chapters = this.state.chapters.filter(c => c.id !== id)
    await this.flush()
    return chapter
  }

  async getFiles(chapterId = null) {
    await this.init()
    return chapterId ? this.state.files.filter(f => f.chapter_id === chapterId) : this.state.files
  }

  async getFile(id) {
    await this.init()
    return this.state.files.find(f => f.id === id) || null
  }

  async findFileBySha256(sha256) {
    if (!sha256) return null
    await this.init()
    return this.state.files.find(f => f.sha256 === sha256) || null
  }

  async findSimilarFileByPhash(phash, threshold = 0.88) {
    if (!phash || phash.length !== 64) return null
    await this.init()
    let bestSim = 0
    let bestFile = null
    for (const f of this.state.files) {
      if (f.phash && f.phash.length === 64) {
        const sim = phashSimilarity(phash, f.phash)
        if (sim > bestSim) {
          bestSim = sim
          bestFile = f
        }
      }
    }
    return bestSim >= threshold ? { similarity: bestSim, file: bestFile } : null
  }

  async createFile(data) {
    await this.init()
    const file = {
      id: crypto.randomUUID(),
      chapter_id: data.chapter_id,
      stage_index: data.stage_index,
      uploaded_by: data.uploaded_by,
      file_name: data.file_name,
      storage_key: data.storage_key,
      mime_type: data.mime_type,
      size_bytes: data.size_bytes,
      saved_bytes: 0,
      is_archived: false,
      sha256: data.sha256 || null,
      phash: data.phash || null,
      created_at: new Date().toISOString()
    }
    this.state.files.push(file)
    await this.flush()
    return file
  }

  async updateFile(id, patch) {
    await this.init()
    const file = this.state.files.find(f => f.id === id)
    if (!file) return null
    Object.assign(file, patch)
    await this.flush()
    return file
  }

  async deleteFile(id) {
    await this.init()
    const file = this.state.files.find(f => f.id === id)
    if (!file) return null
    await this.deleteObject(file.storage_key)
    for (const cm of this.state.comments) {
      if (cm.file_id === id) cm.file_id = null
    }
    this.state.files = this.state.files.filter(f => f.id !== id)
    await this.flush()
    return file
  }

  // Серверная автоархивация gzip для опубликованной главы (СТ-12)
  async archiveChapterFiles(chapterId) {
    await this.init()
    const targets = this.state.files.filter(f => f.chapter_id === chapterId && !f.is_archived && f.stage_index < 3)
    const updated = []
    for (const f of targets) {
      if (f.storage_key.startsWith('seed/')) {
        f.is_archived = true
        f.saved_bytes = f.saved_bytes || Math.round(f.size_bytes * 0.2)
        updated.push({ ...f })
        continue
      }
      const raw = await this.getObject(f.storage_key)
      if (!raw) {
        f.is_archived = true
        updated.push({ ...f })
        continue
      }
      if (raw.byteLength >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
        f.is_archived = true
        updated.push({ ...f })
        continue
      }
      const compressed = await gzipCompress(raw)
      if (compressed.byteLength < raw.byteLength) {
        await this.putObject(f.storage_key, compressed, { mimeType: 'application/gzip' })
        f.saved_bytes = raw.byteLength - compressed.byteLength
      } else {
        f.saved_bytes = 0
      }
      f.is_archived = true
      updated.push({ ...f })
    }
    if (updated.length) await this.flush()
    return updated
  }

  // Комментарии к главам и файлам (СТ-07)
  async getComments(chapterId = null) {
    await this.init()
    const list = chapterId ? this.state.comments.filter(c => c.chapter_id === chapterId) : this.state.comments
    return [...list].sort((a, b) => a.created_at.localeCompare(b.created_at))
  }

  async getComment(id) {
    await this.init()
    return this.state.comments.find(c => c.id === id) || null
  }

  async createComment({ chapter_id, file_id = null, author_id, parent_id = null, body }) {
    await this.init()
    const now = new Date().toISOString()
    const comment = {
      id: crypto.randomUUID(),
      chapter_id,
      file_id: file_id || null,
      author_id,
      parent_id: parent_id || null,
      body,
      is_edited: false,
      created_at: now,
      updated_at: now
    }
    this.state.comments.push(comment)
    await this.flush()
    return comment
  }

  async updateComment(id, body) {
    await this.init()
    const comment = this.state.comments.find(c => c.id === id)
    if (!comment) return null
    comment.body = body
    comment.is_edited = true
    comment.updated_at = new Date().toISOString()
    await this.flush()
    return { ...comment }
  }

  async deleteComment(id) {
    await this.init()
    const comment = this.state.comments.find(c => c.id === id)
    if (!comment) return []
    const removedIds = new Set([id])
    let grew = true
    while (grew) {
      grew = false
      for (const c of this.state.comments) {
        if (c.parent_id && removedIds.has(c.parent_id) && !removedIds.has(c.id)) {
          removedIds.add(c.id)
          grew = true
        }
      }
    }
    this.state.comments = this.state.comments.filter(c => !removedIds.has(c.id))
    await this.flush()
    return [...removedIds]
  }

  async addEvent({ title_id = null, chapter_id = null, actor_id = null, message }) {
    await this.init()
    const ev = {
      id: crypto.randomUUID(),
      title_id,
      chapter_id,
      actor_id,
      message,
      created_at: new Date().toISOString()
    }
    this.state.events.unshift(ev)
    if (this.state.events.length > 500) this.state.events.length = 500
    await this.flush()
    return ev
  }

  async updateEvent(id, message) {
    await this.init()
    const ev = this.state.events.find(e => e.id === id)
    if (!ev) return null
    ev.message = message
    await this.flush()
    return { ...ev }
  }
}

// ============================================================================
// 2. Облачный адаптер Supabase PostgreSQL + Supabase Storage / S3 (Часть 1)
// ============================================================================

class SupabaseCloudStore {
  constructor(env) {
    this.env = env
    this.baseUrl = env.SUPABASE_URL.replace(/\/$/, '')
    this.serviceKey = env.SUPABASE_SERVICE_ROLE_KEY
    this.bucket = env.SUPABASE_STORAGE_BUCKET || 'bakamachi'
    this.seeded = false
  }

  headers(extra = {}) {
    return {
      apikey: this.serviceKey,
      Authorization: `Bearer ${this.serviceKey}`,
      'Content-Type': 'application/json',
      ...extra
    }
  }

  async rest(path, options = {}) {
    const res = await fetch(`${this.baseUrl}/rest/v1/${path}`, {
      method: options.method || 'GET',
      headers: this.headers(options.headers),
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined
    })
    if (!res.ok) {
      const text = await res.text().catch(() => '')
      throw new Error(`Supabase error (${res.status}): ${text}`)
    }
    if (res.status === 204) return null
    const text = await res.text()
    return text ? JSON.parse(text) : null
  }

  async ensureSeeded() {
    if (this.seeded) return
    const existing = await this.rest('titles?select=id&limit=1')
    if (Array.isArray(existing) && existing.length > 0) {
      this.seeded = true
      return
    }
    const seed = createInitialSeed()
    await this.rest('titles', { method: 'POST', body: seed.titles })
    await this.rest('members', { method: 'POST', body: seed.members })
    for (let i = 0; i < seed.chapters.length; i += 100) {
      await this.rest('chapters', { method: 'POST', body: seed.chapters.slice(i, i + 100) })
    }
    for (let i = 0; i < seed.files.length; i += 200) {
      await this.rest('files', { method: 'POST', body: seed.files.slice(i, i + 200) })
    }
    if (seed.comments.length) await this.rest('comments', { method: 'POST', body: seed.comments })
    if (seed.events.length) await this.rest('events', { method: 'POST', body: seed.events })
    this.seeded = true
  }

  async putObject(storageKey, bytes, meta = {}) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
    const encodedKey = storageKey.split('/').map(encodeURIComponent).join('/')
    const res = await fetch(`${this.baseUrl}/storage/v1/object/${this.bucket}/${encodedKey}`, {
      method: 'POST',
      headers: {
        apikey: this.serviceKey,
        Authorization: `Bearer ${this.serviceKey}`,
        'Content-Type': meta.mimeType || 'application/octet-stream',
        'x-upsert': 'true'
      },
      body: u8
    })
    if (!res.ok) throw new Error(`Storage upload failed (${res.status})`)
  }

  async getObject(storageKey) {
    const encodedKey = storageKey.split('/').map(encodeURIComponent).join('/')
    const res = await fetch(`${this.baseUrl}/storage/v1/object/${this.bucket}/${encodedKey}`, {
      headers: {
        apikey: this.serviceKey,
        Authorization: `Bearer ${this.serviceKey}`
      }
    })
    if (!res.ok) return null
    return new Uint8Array(await res.arrayBuffer())
  }

  async deleteObject(storageKey) {
    if (!storageKey || storageKey.startsWith('seed/')) return
    await fetch(`${this.baseUrl}/storage/v1/object/${this.bucket}`, {
      method: 'DELETE',
      headers: this.headers(),
      body: JSON.stringify({ prefixes: [storageKey] })
    }).catch(() => null)
  }

  async createPresignedUploadUrl({ storageKey, mimeType }) {
    if (this.env?.S3_ENDPOINT && this.env?.S3_ACCESS_KEY_ID && this.env?.S3_SECRET_ACCESS_KEY) {
      return {
        uploadUrl: await createS3PresignedUrl({ method: 'PUT', storageKey }, this.env),
        method: 'PUT',
        headers: { 'Content-Type': mimeType }
      }
    }
    const encodedKey = storageKey.split('/').map(encodeURIComponent).join('/')
    const res = await fetch(`${this.baseUrl}/storage/v1/object/upload/sign/${this.bucket}/${encodedKey}`, {
      method: 'POST',
      headers: this.headers()
    })
    if (!res.ok) throw new Error('Не удалось получить подписанный URL загрузки из Supabase Storage')
    const data = await res.json()
    return {
      uploadUrl: `${this.baseUrl}/storage/v1${data.url}`,
      method: 'PUT',
      headers: { 'Content-Type': mimeType }
    }
  }

  async createPresignedDownloadUrl({ storageKey, fileName = '', mimeType = '' }, origin) {
    if (storageKey.startsWith('seed/')) {
      const params = await createPresignedParams({ method: 'GET', storageKey, mimeType, maxBytes: 0 }, this.env)
      const q = new URLSearchParams({ exp: String(params.exp), sig: params.sig })
      if (mimeType) q.set('mime', mimeType)
      if (fileName) q.set('name', fileName)
      return `${origin}/api/storage/object/${encodeURIComponent(storageKey)}?${q.toString()}`
    }
    if (this.env?.S3_ENDPOINT && this.env?.S3_ACCESS_KEY_ID && this.env?.S3_SECRET_ACCESS_KEY) {
      return await createS3PresignedUrl({ method: 'GET', storageKey }, this.env)
    }
    const encodedKey = storageKey.split('/').map(encodeURIComponent).join('/')
    const res = await fetch(`${this.baseUrl}/storage/v1/object/sign/${this.bucket}/${encodedKey}`, {
      method: 'POST',
      headers: this.headers(),
      body: JSON.stringify({ expiresIn: 900, download: fileName || true })
    })
    if (!res.ok) throw new Error('Не удалось создать подписанный URL скачивания')
    const data = await res.json()
    return `${this.baseUrl}/storage/v1${data.signedURL}`
  }

  async getBootstrap() {
    await this.ensureSeeded()
    const [titles, members, chapters, files, comments, events] = await Promise.all([
      this.rest('titles?select=*&order=created_at.asc'),
      this.rest('members?select=*&order=created_at.asc'),
      this.rest('chapters?select=*&order=number.desc'),
      this.rest('files?select=*&order=created_at.asc&limit=5000'),
      this.rest('comments?select=*&order=created_at.asc'),
      this.rest('events?select=*&order=created_at.desc&limit=150')
    ])
    return { mode: 'supabase', titles, members, chapters, files, comments, events }
  }

  async getTitles() {
    await this.ensureSeeded()
    return this.rest('titles?select=*&order=created_at.asc')
  }

  async getTitle(id) {
    const rows = await this.rest(`titles?id=eq.${encodeURIComponent(id)}&select=*`)
    return rows?.[0] || null
  }

  async createTitle(name) {
    const rows = await this.rest('titles', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: { name }
    })
    return rows[0]
  }

  async updateTitle(id, patch) {
    const rows = await this.rest(`titles?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: patch
    })
    return rows?.[0] || null
  }

  async getMembers() {
    await this.ensureSeeded()
    return this.rest('members?select=*&order=created_at.asc')
  }

  async getMember(id) {
    const rows = await this.rest(`members?id=eq.${encodeURIComponent(id)}&select=*`)
    return rows?.[0] || null
  }

  async createMember({ display_name, roles, xp }) {
    const rows = await this.rest('members', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: { display_name, roles, xp, is_active: true }
    })
    return rows[0]
  }

  async updateMember(id, patch) {
    const rows = await this.rest(`members?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: patch
    })
    return rows?.[0] || null
  }

  async addMemberXp(id, delta) {
    const member = await this.getMember(id)
    if (!member) return null
    return this.updateMember(id, { xp: Math.max(0, (member.xp || 0) + delta) })
  }

  async getChapters(titleId = null) {
    const filter = titleId ? `title_id=eq.${encodeURIComponent(titleId)}&` : ''
    return this.rest(`chapters?${filter}select=*&order=number.desc`)
  }

  async getChapter(id) {
    const rows = await this.rest(`chapters?id=eq.${encodeURIComponent(id)}&select=*`)
    return rows?.[0] || null
  }

  async findChapterByNumber(titleId, number) {
    const rows = await this.rest(`chapters?title_id=eq.${encodeURIComponent(titleId)}&number=eq.${Number(number)}&select=*`)
    return rows?.[0] || null
  }

  async findChapterBySourceUrlNorm(norm, excludeId = null) {
    if (!norm) return null
    const ex = excludeId ? `&id=neq.${encodeURIComponent(excludeId)}` : ''
    const rows = await this.rest(`chapters?source_url_norm=eq.${encodeURIComponent(norm)}${ex}&select=*&limit=1`)
    return rows?.[0] || null
  }

  async createChapter(data) {
    const rows = await this.rest('chapters', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: data
    })
    return rows[0]
  }

  async updateChapterOptimistic(id, expectedVersion, patch) {
    const verFilter = expectedVersion !== undefined && expectedVersion !== null ? `&version=eq.${Number(expectedVersion)}` : ''
    const current = await this.getChapter(id)
    if (!current) return { notFound: true }
    if (expectedVersion !== undefined && expectedVersion !== null && Number(expectedVersion) !== current.version) {
      return { conflict: true, current }
    }
    const rows = await this.rest(`chapters?id=eq.${encodeURIComponent(id)}${verFilter}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: { ...patch, version: current.version + 1, updated_at: new Date().toISOString() }
    })
    if (!rows?.length) {
      const fresh = await this.getChapter(id)
      return fresh ? { conflict: true, current: fresh } : { notFound: true }
    }
    return { chapter: rows[0] }
  }

  async bulkReassignChapters(updaterFn) {
    const active = await this.rest('chapters?stage=lt.4&select=*')
    const changed = []
    for (const ch of active) {
      const clone = { ...ch }
      if (updaterFn(clone)) {
        const res = await this.updateChapterOptimistic(ch.id, ch.version, {
          scout_id: clone.scout_id,
          cleaner_id: clone.cleaner_id,
          translator_id: clone.translator_id,
          typesetter_id: clone.typesetter_id,
          publisher_id: clone.publisher_id
        })
        if (res.chapter) changed.push(res.chapter)
      }
    }
    return changed
  }

  async deleteChapter(id) {
    const chapter = await this.getChapter(id)
    if (!chapter) return null
    const chFiles = await this.getFiles(id)
    for (const f of chFiles) await this.deleteObject(f.storage_key)
    await this.rest(`chapters?id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' })
    return chapter
  }

  async getFiles(chapterId = null) {
    const filter = chapterId ? `chapter_id=eq.${encodeURIComponent(chapterId)}&` : ''
    return this.rest(`files?${filter}select=*&order=created_at.asc`)
  }

  async getFile(id) {
    const rows = await this.rest(`files?id=eq.${encodeURIComponent(id)}&select=*`)
    return rows?.[0] || null
  }

  async findFileBySha256(sha256) {
    if (!sha256) return null
    const rows = await this.rest(`files?sha256=eq.${encodeURIComponent(sha256)}&select=*&limit=1`)
    return rows?.[0] || null
  }

  async findSimilarFileByPhash(phash, threshold = 0.88) {
    if (!phash || phash.length !== 64) return null
    const rows = await this.rest('files?phash=not.is.null&select=*')
    let bestSim = 0
    let bestFile = null
    for (const f of rows || []) {
      if (f.phash?.length === 64) {
        const sim = phashSimilarity(phash, f.phash)
        if (sim > bestSim) {
          bestSim = sim
          bestFile = f
        }
      }
    }
    return bestSim >= threshold ? { similarity: bestSim, file: bestFile } : null
  }

  async createFile(data) {
    const rows = await this.rest('files', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: data
    })
    return rows[0]
  }

  async updateFile(id, patch) {
    const rows = await this.rest(`files?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: patch
    })
    return rows?.[0] || null
  }

  async deleteFile(id) {
    const file = await this.getFile(id)
    if (!file) return null
    await this.deleteObject(file.storage_key)
    await this.rest(`files?id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' })
    return file
  }

  async archiveChapterFiles(chapterId) {
    const chFiles = await this.getFiles(chapterId)
    const targets = chFiles.filter(f => !f.is_archived && f.stage_index < 3)
    const updated = []
    for (const f of targets) {
      let saved_bytes = f.saved_bytes || 0
      if (!f.storage_key.startsWith('seed/')) {
        const raw = await this.getObject(f.storage_key)
        if (raw && !(raw.byteLength >= 2 && raw[0] === 0x1f && raw[1] === 0x8b)) {
          const gz = await gzipCompress(raw)
          if (gz.byteLength < raw.byteLength) {
            await this.putObject(f.storage_key, gz, { mimeType: 'application/gzip' })
            saved_bytes = raw.byteLength - gz.byteLength
          }
        }
      } else {
        saved_bytes = saved_bytes || Math.round(f.size_bytes * 0.2)
      }
      const row = await this.updateFile(f.id, { is_archived: true, saved_bytes })
      if (row) updated.push(row)
    }
    return updated
  }

  async getComments(chapterId = null) {
    const filter = chapterId ? `chapter_id=eq.${encodeURIComponent(chapterId)}&` : ''
    return this.rest(`comments?${filter}select=*&order=created_at.asc`)
  }

  async getComment(id) {
    const rows = await this.rest(`comments?id=eq.${encodeURIComponent(id)}&select=*`)
    return rows?.[0] || null
  }

  async createComment(data) {
    const rows = await this.rest('comments', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: data
    })
    return rows[0]
  }

  async updateComment(id, body) {
    const rows = await this.rest(`comments?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: { body, is_edited: true, updated_at: new Date().toISOString() }
    })
    return rows?.[0] || null
  }

  async deleteComment(id) {
    const comment = await this.getComment(id)
    if (!comment) return []
    const all = await this.getComments(comment.chapter_id)
    const removed = new Set([id])
    let grew = true
    while (grew) {
      grew = false
      for (const c of all) {
        if (c.parent_id && removed.has(c.parent_id) && !removed.has(c.id)) {
          removed.add(c.id)
          grew = true
        }
      }
    }
    await this.rest(`comments?id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' })
    return [...removed]
  }

  async addEvent(data) {
    const rows = await this.rest('events', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: data
    })
    return rows[0]
  }

  async updateEvent(id, message) {
    const rows = await this.rest(`events?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: { message }
    })
    return rows?.[0] || null
  }
}

const storesByEnv = new WeakMap()
let defaultStore = null

export function getStore(env) {
  if (env && typeof env === 'object') {
    let store = storesByEnv.get(env)
    if (!store) {
      store = env.SUPABASE_URL && env.SUPABASE_SERVICE_ROLE_KEY
        ? new SupabaseCloudStore(env)
        : new EmbeddedCloudStore(env)
      storesByEnv.set(env, store)
    }
    return store
  }
  if (!defaultStore) defaultStore = new EmbeddedCloudStore({})
  return defaultStore
}

export { STAGE_POINTS }
