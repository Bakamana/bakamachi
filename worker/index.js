// ============================================================================
// worker/index.js · Серверный обработчик API, Presigned Storage, Realtime SSE,
// заголовки безопасности (CSP / HSTS) и контроль прав доступа (RBAC)
// ============================================================================

import {
  ROLE_KEYS,
  STEP_ROLES,
  STAGE_POINTS,
  b64ToBytes,
  verifyPassword,
  getClientKey,
  checkLoginRateLimit,
  recordLoginFailure,
  clearLoginFailures,
  createSessionToken,
  verifySessionToken,
  extractTokenFromRequest,
  makeSessionCookie,
  verifyPresignedParams,
  isAdmin,
  hasRole,
  canMemberWorkOnStep
} from './auth.js'

import {
  MIME_BY_EXT,
  MAX_COVER_BYTES,
  MAX_FILE_BYTES,
  isoDay,
  normalizeSourceUrl,
  verifyFileSignature,
  validateUploadMetadata,
  sha256Hex,
  gzipDecompress,
  getStore
} from './store.js'

const STAGE_NAMES = [
  'Поиск / Исходники',
  'Клин и Перевод',
  'Тайпсет',
  'Проверка / Релиз',
  'Опубликовано'
]

const STEP_NAMES = ['Исходники', 'Клин', 'Перевод', 'Тайпсет', 'Публикация']
const STAGE_TASKS = [[0], [1, 2], [3], [4], [4]]

const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' blob:",
  "worker-src 'self' blob:",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' blob: data: https:",
  "connect-src 'self' https: wss: ws:",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'"
].join('; ')

export function securityHeaders(contentType, extra = {}) {
  return {
    'Content-Type': contentType,
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Content-Security-Policy': CSP_POLICY,
    ...extra
  }
}

function respond(body, contentType, status = 200, extraHeaders = {}) {
  return new Response(body, { status, headers: securityHeaders(contentType, extraHeaders) })
}

function json(data, status = 200, extraHeaders = {}) {
  return respond(JSON.stringify(data), 'application/json; charset=utf-8', status, extraHeaders)
}

async function readJson(req, maxBytes = 65536) {
  const len = Number(req.headers.get('content-length') || 0)
  if (len > maxBytes) throw Object.assign(new Error('Слишком большой запрос'), { status: 413 })
  const text = await req.text()
  if (text.length > maxBytes) throw Object.assign(new Error('Слишком большой запрос'), { status: 413 })
  if (!text) return {}
  try {
    return JSON.parse(text)
  } catch {
    throw Object.assign(new Error('Некорректный JSON'), { status: 400 })
  }
}

// Realtime SSE подписки, изолированные по объекту env (СТ-15)
const sseSubscribersByEnv = new WeakMap()
const fallbackSubscribers = new Set()

function getSubscribers(env) {
  if (env && typeof env === 'object') {
    let set = sseSubscribersByEnv.get(env)
    if (!set) {
      set = new Set()
      sseSubscribersByEnv.set(env, set)
    }
    return set
  }
  return fallbackSubscribers
}

const sseEncoder = new TextEncoder()

export function broadcastRealtime(env, payload) {
  const subs = getSubscribers(env)
  if (!subs.size) return
  const packet = sseEncoder.encode(`data: ${JSON.stringify({ ...payload, ts: Date.now() })}\n\n`)
  for (const ctrl of [...subs]) {
    try {
      ctrl.enqueue(packet)
    } catch {
      subs.delete(ctrl)
    }
  }
}

function safeFileName(name) {
  return String(name || 'file').replace(/[^a-zA-Z0-9а-яА-ЯёЁ._-]/g, '_').slice(0, 120)
}

function sanitizeCommentBody(raw) {
  if (typeof raw !== 'string') return ''
  return raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '').trim()
}

// Валидация активной сессии и текущего участника
async function authenticate(req, env, store, requireMember = true) {
  const token = extractTokenFromRequest(req)
  const session = await verifySessionToken(token, env)
  if (!session) return { error: json({ error: 'Требуется авторизация' }, 401) }

  const headerMemberId = req.headers.get('x-member-id')
  const memberId = headerMemberId || session.member_id || null
  let member = null
  if (memberId) {
    member = await store.getMember(memberId)
    if (!member || !member.is_active) {
      member = null
    }
  }
  if (requireMember && !member) {
    return { error: json({ error: 'Выберите активный профиль участника' }, 403) }
  }
  return { session, member, token }
}

// Начисление XP с защитой от повторной выплаты через paid_stages (СТ-14)
async function awardStageXp(store, chapter, stepIndex) {
  const paid = Array.isArray(chapter.paid_stages) ? [...chapter.paid_stages] : []
  if (paid.includes(stepIndex)) return { paid_stages: paid, member: null, bonusText: '' }
  const assigneeFields = ['scout_id', 'cleaner_id', 'translator_id', 'typesetter_id', 'publisher_id']
  const assigneeId = chapter[assigneeFields[stepIndex]]
  if (!assigneeId) return { paid_stages: paid, member: null, bonusText: '' }

  paid.push(stepIndex)
  const pts = STAGE_POINTS[stepIndex] || 0
  const updatedMember = await store.addMemberXp(assigneeId, pts)
  const ev = await store.addEvent({
    title_id: chapter.title_id,
    chapter_id: chapter.id,
    actor_id: assigneeId,
    message: `${STEP_NAMES[stepIndex]} · Глава ${chapter.number} · +${pts} XP`
  })
  return { paid_stages: paid, member: updatedMember, event: ev, bonusText: ` · +${pts} XP` }
}

// Минимальный валидный 1x1 PNG для синтеза seed-файлов при прямом скачивании по Presigned URL
const DEMO_PNG_B64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='

export function createWorker(assets) {
  return {
    async fetch(req, env = {}) {
      const url = new URL(req.url)
      const path = decodeURIComponent(url.pathname)
      const method = req.method.toUpperCase()
      const isHttps = url.protocol === 'https:'
      const store = getStore(env)

      try {
        // 1. Публичные статические ресурсы оболочки входа (без секретов и имён команды · НФТ-06)
        if (method === 'GET' || method === 'HEAD') {
          if (path === '/healthz') {
            return respond(method === 'HEAD' ? null : 'ok', 'text/plain; charset=utf-8')
          }
          if (path === '/' || path === '/index.html') {
            return respond(method === 'HEAD' ? null : assets.html, 'text/html; charset=utf-8')
          }
          if (path === '/style.css') {
            return respond(method === 'HEAD' ? null : assets.css, 'text/css; charset=utf-8')
          }
          if (path === '/gate.js') {
            return respond(method === 'HEAD' ? null : assets.gate, 'application/javascript; charset=utf-8')
          }
          if (path === '/cover.jpeg') {
            const titles = await store.getTitles().catch(() => [])
            const primary = titles?.[0]
            if (primary?.cover_storage_key) {
              const customBytes = await store.getObject(primary.cover_storage_key).catch(() => null)
              if (customBytes) {
                const ext = primary.cover_storage_key.split('.').pop().toLowerCase()
                const mime = MIME_BY_EXT[ext] || 'image/jpeg'
                return respond(method === 'HEAD' ? null : customBytes, mime)
              }
            }
            return respond(method === 'HEAD' ? null : b64ToBytes(assets.image), 'image/jpeg')
          }
        }

        // 2. Вход по общему паролю с PBKDF2 и защитой от брутфорса (ПТ-01, НФТ-05, НФТ-11)
        if (path === '/unlock' && method === 'POST') {
          const clientKey = getClientKey(req, env)
          const limit = checkLoginRateLimit(clientKey)
          if (!limit.allowed) {
            return respond(
              JSON.stringify({ error: `Слишком много попыток входа. Повторите через ${limit.retryAfterSec} сек.`, retryAfter: limit.retryAfterSec }),
              'application/json; charset=utf-8',
              429,
              { 'Retry-After': String(limit.retryAfterSec) }
            )
          }
          if (!req.headers.get('content-type')?.startsWith('application/json') || Number(req.headers.get('content-length')) > 1024) {
            return respond('', 'text/plain; charset=utf-8', 400)
          }
          if (!env.TEAM_PASSWORD_RECORD) {
            return respond('', 'text/plain; charset=utf-8', 503)
          }
          const body = await req.json().catch(() => null)
          const ok = await verifyPassword(body?.password, env.TEAM_PASSWORD_RECORD)
          if (!ok) {
            recordLoginFailure(clientKey)
            const afterFail = checkLoginRateLimit(clientKey)
            if (!afterFail.allowed) {
              return respond(
                JSON.stringify({ error: `Превышен лимит попыток. Подождите ${afterFail.retryAfterSec} сек.`, retryAfter: afterFail.retryAfterSec }),
                'application/json; charset=utf-8',
                429,
                { 'Retry-After': String(afterFail.retryAfterSec) }
              )
            }
            return respond('', 'text/plain; charset=utf-8', 401)
          }
          clearLoginFailures(clientKey)
          const sessionToken = await createSessionToken({ member_id: null }, env)
          return respond(assets.app, 'application/javascript; charset=utf-8', 200, {
            'Set-Cookie': makeSessionCookie(sessionToken, isHttps),
            'X-Session-Token': sessionToken
          })
        }

        // 3. Обработчик Presigned URL для встроенного Object Storage (СТ-10)
        if (path.startsWith('/api/storage/object/')) {
          const storageKey = url.pathname.slice('/api/storage/object/'.length)
            ? decodeURIComponent(url.pathname.slice('/api/storage/object/'.length))
            : ''
          const exp = url.searchParams.get('exp')
          const sig = url.searchParams.get('sig')
          const mime = url.searchParams.get('mime') || ''
          const max = Number(url.searchParams.get('max') || 0)

          if (method === 'PUT') {
            const validSig = await verifyPresignedParams(
              { method: 'PUT', storageKey, exp, sig, mimeType: mime, maxBytes: max },
              env
            )
            if (!validSig) return json({ error: 'Подписанный URL загрузки недействителен или истёк' }, 403)
            const buf = new Uint8Array(await req.arrayBuffer())
            if (!buf.byteLength) return json({ error: 'Пустой файл' }, 400)
            if (max > 0 && buf.byteLength > max) return json({ error: 'Превышен допустимый размер файла' }, 413)
            await store.putObject(storageKey, buf, { mimeType: mime || req.headers.get('content-type') || 'application/octet-stream' })
            return json({ ok: true, storageKey, sizeBytes: buf.byteLength })
          }

          if (method === 'GET' || method === 'HEAD') {
            const validSig = await verifyPresignedParams(
              { method: 'GET', storageKey, exp, sig, mimeType: mime, maxBytes: 0 },
              env
            )
            if (!validSig) return json({ error: 'Подписанный URL скачивания недействителен или истёк' }, 403)

            let raw = null
            if (storageKey.startsWith('seed/')) {
              const chapMatch = storageKey.match(/^seed\/(\d+)\//)
              const chapNum = chapMatch ? chapMatch[1] : '1'
              if (storageKey.endsWith('.txt')) {
                raw = new TextEncoder().encode(
                  `Глава ${chapNum} · Перевод\n\n— Лифт снова остановился на тринадцатом этаже.\n— Но в нашем здании всего двенадцать.`
                )
              } else {
                raw = b64ToBytes(DEMO_PNG_B64)
              }
            } else {
              raw = await store.getObject(storageKey)
            }
            if (!raw) return json({ error: 'Объект не найден в хранилище' }, 404)
            const unpacked = await gzipDecompress(raw)
            const dlName = url.searchParams.get('name')
            const extra = {}
            if (dlName) {
              extra['Content-Disposition'] = `attachment; filename*=UTF-8''${encodeURIComponent(dlName)}`
            }
            return respond(method === 'HEAD' ? null : unpacked, mime || 'application/octet-stream', 200, extra)
          }
        }

        // Все остальные не-/api маршруты возвращают 404 (защита внутренних скриптов · НФТ-06)
        if (!path.startsWith('/api/')) {
          return respond('', 'text/plain; charset=utf-8', 404)
        }

        // 4. Realtime-поток Server-Sent Events (СТ-15)
        if (path === '/api/realtime' && method === 'GET') {
          const auth = await authenticate(req, env, store, false)
          if (auth.error) return auth.error
          const subs = getSubscribers(env)
          let ctrlRef = null
          let pingTimer = null

          const stream = new ReadableStream({
            start(controller) {
              ctrlRef = controller
              subs.add(controller)
              controller.enqueue(sseEncoder.encode(`retry: 2000\ndata: ${JSON.stringify({ type: 'connected', ts: Date.now() })}\n\n`))
              pingTimer = setInterval(() => {
                try {
                  controller.enqueue(sseEncoder.encode(': ping\n\n'))
                } catch {
                  clearInterval(pingTimer)
                  subs.delete(controller)
                }
              }, 20000)
              req.signal?.addEventListener('abort', () => {
                clearInterval(pingTimer)
                subs.delete(controller)
                try { controller.close() } catch {}
              })
            },
            cancel() {
              clearInterval(pingTimer)
              if (ctrlRef) subs.delete(ctrlRef)
            }
          })

          return new Response(stream, {
            status: 200,
            headers: securityHeaders('text/event-stream; charset=utf-8', {
              Connection: 'keep-alive',
              'X-Accel-Buffering': 'no'
            })
          })
        }

        // 5. Сессия, выбор профиля и выход (ПТ-02, ПТ-03)
        if (path === '/api/logout' && method === 'POST') {
          return json({ ok: true }, 200, { 'Set-Cookie': makeSessionCookie('', isHttps, 0) })
        }

        if (path === '/api/bootstrap' && method === 'GET') {
          const auth = await authenticate(req, env, store, false)
          if (auth.error) return auth.error
          const snapshot = await store.getBootstrap()
          return json({
            ...snapshot,
            activeMemberId: auth.member?.id || null
          })
        }

        if (path === '/api/session/member' && method === 'POST') {
          const auth = await authenticate(req, env, store, false)
          if (auth.error) return auth.error
          const body = await readJson(req)
          let member = null
          if (body.member_id !== null && body.member_id !== undefined && body.member_id !== '') {
            member = await store.getMember(String(body.member_id))
            if (!member || !member.is_active) {
              return json({ error: 'Профиль не найден или деактивирован' }, 404)
            }
          }
          const nextToken = await createSessionToken({ member_id: member?.id || null }, env)
          return json(
            { ok: true, token: nextToken, member },
            200,
            {
              'Set-Cookie': makeSessionCookie(nextToken, isHttps),
              'X-Session-Token': nextToken
            }
          )
        }

        // Обложка конкретного тайтла (GET /api/titles/:id/cover доступен всем авторизованным сессиям)
        const coverGetMatch = path.match(/^\/api\/titles\/([^/]+)\/cover$/)
        if (coverGetMatch && (method === 'GET' || method === 'HEAD')) {
          const auth = await authenticate(req, env, store, false)
          if (auth.error) return auth.error
          const title = await store.getTitle(coverGetMatch[1])
          if (title?.cover_storage_key) {
            const bytes = await store.getObject(title.cover_storage_key)
            if (bytes) {
              const ext = title.cover_storage_key.split('.').pop().toLowerCase()
              return respond(method === 'HEAD' ? null : bytes, MIME_BY_EXT[ext] || 'image/jpeg')
            }
          }
          return respond(method === 'HEAD' ? null : b64ToBytes(assets.image), 'image/jpeg')
        }

        // Все последующие операции требуют выбранного активного участника
        const auth = await authenticate(req, env, store, true)
        if (auth.error) return auth.error
        const actor = auth.member

        // ====================================================================
        // 6. Тайтлы и кастомная обложка главной страницы (ПТ-04, ПТ-05, СТ-06)
        // ====================================================================

        if (path === '/api/titles' && method === 'POST') {
          if (!isAdmin(actor)) return json({ error: 'Управление тайтлами доступно только администраторам' }, 403)
          const body = await readJson(req)
          const name = String(body.name || '').trim()
          if (!name || name.length > 160) return json({ error: 'Введите название тайтла (до 160 символов)' }, 400)
          const title = await store.createTitle(name)
          const event = await store.addEvent({
            title_id: title.id,
            actor_id: actor.id,
            message: `создал(а) новый тайтл «${title.name}»`
          })
          broadcastRealtime(env, { type: 'title:created', title, event })
          return json({ title, event }, 201)
        }

        const titleMatch = path.match(/^\/api\/titles\/([^/]+)$/)
        if (titleMatch && method === 'PATCH') {
          if (!isAdmin(actor)) return json({ error: 'Изменение тайтла доступно только администраторам' }, 403)
          const body = await readJson(req)
          const name = String(body.name || '').trim()
          if (!name || name.length > 160) return json({ error: 'Введите уникальное название тайтла' }, 400)
          const title = await store.updateTitle(titleMatch[1], { name })
          if (!title) return json({ error: 'Тайтл не найден' }, 404)
          const event = await store.addEvent({
            title_id: title.id,
            actor_id: actor.id,
            message: `переименовал(а) тайтл в «${title.name}»`
          })
          broadcastRealtime(env, { type: 'title:updated', title, event })
          return json({ title, event })
        }

        const coverPresignMatch = path.match(/^\/api\/titles\/([^/]+)\/cover\/presign$/)
        if (coverPresignMatch && method === 'POST') {
          if (!isAdmin(actor)) return json({ error: 'Загрузка обложки доступна только администраторам' }, 403)
          const title = await store.getTitle(coverPresignMatch[1])
          if (!title) return json({ error: 'Тайтл не найден' }, 404)
          const body = await readJson(req)
          const check = validateUploadMetadata({
            fileName: body.fileName,
            mimeType: body.mimeType,
            sizeBytes: body.sizeBytes,
            isCover: true
          })
          if (!check.ok) return json({ error: check.reason }, 400)
          const storageKey = `covers/${title.id}/${Date.now()}_${crypto.randomUUID().slice(0, 8)}.${check.ext}`
          const presigned = await store.createPresignedUploadUrl(
            { storageKey, mimeType: check.mimeType, maxBytes: MAX_COVER_BYTES },
            url.origin
          )
          return json({ ...presigned, storageKey, mimeType: check.mimeType })
        }

        const coverCommitMatch = path.match(/^\/api\/titles\/([^/]+)\/cover$/)
        if (coverCommitMatch && method === 'PUT') {
          if (!isAdmin(actor)) return json({ error: 'Изменение обложки доступно только администраторам' }, 403)
          const title = await store.getTitle(coverCommitMatch[1])
          if (!title) return json({ error: 'Тайтл не найден' }, 404)
          const body = await readJson(req)
          const storageKey = String(body.storageKey || '')
          if (!storageKey.startsWith(`covers/${title.id}/`)) {
            return json({ error: 'Некорректный ключ объекта обложки' }, 400)
          }
          const ext = storageKey.split('.').pop().toLowerCase()
          const uploadedBytes = await store.getObject(storageKey)
          if (!uploadedBytes) return json({ error: 'Файл обложки не найден в облачном хранилище' }, 400)
          if (uploadedBytes.byteLength > MAX_COVER_BYTES) {
            await store.deleteObject(storageKey)
            return json({ error: 'Обложка превышает максимальный размер 8 МБ' }, 413)
          }
          const sigCheck = verifyFileSignature(uploadedBytes, ext, false)
          if (!sigCheck.ok) {
            await store.deleteObject(storageKey)
            return json({ error: sigCheck.reason }, 400)
          }
          if (title.cover_storage_key && title.cover_storage_key !== storageKey) {
            await store.deleteObject(title.cover_storage_key)
          }
          const nowIso = new Date().toISOString()
          const coverUrl = `/api/titles/${title.id}/cover?v=${Date.now()}`
          const updated = await store.updateTitle(title.id, {
            cover_url: coverUrl,
            cover_storage_key: storageKey,
            cover_updated_by: actor.id,
            cover_updated_at: nowIso
          })
          const event = await store.addEvent({
            title_id: title.id,
            actor_id: actor.id,
            message: `обновил(а) обложку тайтла «${title.name}»`
          })
          broadcastRealtime(env, { type: 'title:updated', title: updated, event })
          return json({ title: updated, event })
        }

        if (coverCommitMatch && method === 'DELETE') {
          if (!isAdmin(actor)) return json({ error: 'Сброс обложки доступен только администраторам' }, 403)
          const title = await store.getTitle(coverCommitMatch[1])
          if (!title) return json({ error: 'Тайтл не найден' }, 404)
          if (title.cover_storage_key) {
            await store.deleteObject(title.cover_storage_key)
          }
          const updated = await store.updateTitle(title.id, {
            cover_url: null,
            cover_storage_key: null,
            cover_updated_by: actor.id,
            cover_updated_at: new Date().toISOString()
          })
          const event = await store.addEvent({
            title_id: title.id,
            actor_id: actor.id,
            message: `сбросил(а) обложку тайтла «${title.name}» к стандартной`
          })
          broadcastRealtime(env, { type: 'title:updated', title: updated, event })
          return json({ title: updated, event })
        }

        // ====================================================================
        // 7. Участники команды, роли и защита последнего админа (ПТ-04, СТ-14)
        // ====================================================================

        if (path === '/api/members' && method === 'POST') {
          if (!isAdmin(actor)) return json({ error: 'Добавление участников доступно только администраторам' }, 403)
          const body = await readJson(req)
          const display_name = String(body.display_name || '').trim()
          if (!/^[а-яёa-z0-9 _-]{1,28}$/i.test(display_name)) {
            return json({ error: 'Введите уникальное имя (буквы, цифры, пробел, до 28 символов)' }, 400)
          }
          const roles = Array.isArray(body.roles) ? body.roles.filter(r => ROLE_KEYS.includes(r)) : []
          if (!roles.length) return json({ error: 'Выберите хотя бы одну роль' }, 400)
          const xp = Number(body.xp ?? 0)
          if (!Number.isSafeInteger(xp) || xp < 0) return json({ error: 'XP должен быть целым числом от 0' }, 400)

          const member = await store.createMember({ display_name, roles, xp })
          const event = await store.addEvent({
            actor_id: actor.id,
            message: `добавил(а) участника ${member.display_name}`
          })
          broadcastRealtime(env, { type: 'member:created', member, event })
          return json({ member, event }, 201)
        }

        const memberMatch = path.match(/^\/api\/members\/([^/]+)$/)
        if (memberMatch && method === 'PATCH') {
          if (!isAdmin(actor)) return json({ error: 'Редактирование участников доступно только администраторам' }, 403)
          const target = await store.getMember(memberMatch[1])
          if (!target || !target.is_active) return json({ error: 'Участник не найден' }, 404)

          const body = await readJson(req)
          const display_name = String(body.display_name ?? target.display_name).trim()
          if (!/^[а-яёa-z0-9 _-]{1,28}$/i.test(display_name)) {
            return json({ error: 'Введите уникальное имя (буквы, цифры, пробел, до 28 символов)' }, 400)
          }
          const roles = Array.isArray(body.roles) ? [...new Set(body.roles.filter(r => ROLE_KEYS.includes(r)))] : target.roles
          if (!roles.length) return json({ error: 'У каждого участника должна быть хотя бы одна роль' }, 400)
          const xp = Number(body.xp ?? target.xp)
          if (!Number.isSafeInteger(xp) || xp < 0) return json({ error: 'XP должен быть целым числом от 0' }, 400)

          const allMembers = await store.getMembers()
          const otherActive = allMembers.filter(m => m.is_active && m.id !== target.id)
          for (const requiredRole of ROLE_KEYS) {
            if (!roles.includes(requiredRole) && !otherActive.some(m => m.roles.includes(requiredRole))) {
              if (requiredRole === 'admin') {
                return json({ error: 'Нельзя снять права с последнего администратора' }, 400)
              }
              return json({ error: `В команде должен оставаться хотя бы один участник с ролью «${requiredRole}»` }, 400)
            }
          }

          const updatedMember = await store.updateMember(target.id, { display_name, roles, xp })
          const freshMembers = await store.getMembers()
          const activeMembers = freshMembers.filter(m => m.is_active)
          const fields = ['scout_id', 'cleaner_id', 'translator_id', 'typesetter_id', 'publisher_id']

          const changedChapters = await store.bulkReassignChapters(ch => {
            if (ch.stage >= 4) return false
            let touched = false
            STEP_ROLES.forEach((stepRole, idx) => {
              const field = fields[idx]
              if (ch[field] === target.id && !roles.includes(stepRole)) {
                const replacement = activeMembers.find(m => m.roles.includes(stepRole))
                if (replacement) {
                  ch[field] = replacement.id
                  touched = true
                }
              }
            })
            return touched
          })

          const event = await store.addEvent({
            actor_id: actor.id,
            message: `обновил(а) профиль и роли · ${updatedMember.display_name}`
          })
          broadcastRealtime(env, {
            type: 'members:sync',
            members: await store.getMembers(),
            chapters: changedChapters,
            event
          })
          return json({ member: updatedMember, changedChapters, event })
        }

        const memberDeactivateMatch = path.match(/^\/api\/members\/([^/]+)\/deactivate$/)
        if (memberDeactivateMatch && method === 'POST') {
          if (!isAdmin(actor)) return json({ error: 'Удаление участников доступно только администраторам' }, 403)
          const target = await store.getMember(memberDeactivateMatch[1])
          if (!target || !target.is_active) return json({ error: 'Участник не найден' }, 404)

          const allMembers = await store.getMembers()
          const otherActive = allMembers.filter(m => m.is_active && m.id !== target.id)
          if (target.roles.includes('admin') && !otherActive.some(m => m.roles.includes('admin'))) {
            return json({ error: 'Сначала назначьте другого администратора' }, 400)
          }

          const body = await readJson(req)
          const reassignments = body.reassignments && typeof body.reassignments === 'object' ? body.reassignments : {}
          const fields = ['scout_id', 'cleaner_id', 'translator_id', 'typesetter_id', 'publisher_id']

          for (const [roleKey, replacementId] of Object.entries(reassignments)) {
            if (!STEP_ROLES.includes(roleKey)) continue
            const rep = otherActive.find(m => m.id === replacementId)
            if (!rep) return json({ error: 'Выберите активного участника для переназначения' }, 400)
          }

          const allChapters = await store.getChapters()
          for (const ch of allChapters) {
            if (ch.stage >= 4) continue
            for (let idx = 0; idx < fields.length; idx++) {
              if (ch[fields[idx]] === target.id && !reassignments[STEP_ROLES[idx]]) {
                return json({ error: 'Необходимо переназначить все незавершённые задачи участника' }, 400)
              }
            }
          }

          for (const roleKey of STEP_ROLES) {
            if (target.roles.includes(roleKey) && !otherActive.some(m => m.roles.includes(roleKey))) {
              if (!reassignments[roleKey]) {
                return json({ error: `Передайте единственную роль «${roleKey}» другому участнику` }, 400)
              }
            }
          }

          for (const [roleKey, replacementId] of Object.entries(reassignments)) {
            if (!STEP_ROLES.includes(roleKey)) continue
            const rep = await store.getMember(replacementId)
            if (rep && !rep.roles.includes(roleKey)) {
              await store.updateMember(rep.id, { roles: [...rep.roles, roleKey] })
            }
          }

          const changedChapters = await store.bulkReassignChapters(ch => {
            if (ch.stage >= 4) return false
            let touched = false
            STEP_ROLES.forEach((roleKey, idx) => {
              const field = fields[idx]
              if (ch[field] === target.id && reassignments[roleKey]) {
                ch[field] = reassignments[roleKey]
                touched = true
              }
            })
            return touched
          })

          await store.updateMember(target.id, {
            is_active: false,
            roles: [],
            xp: 0
          })

          const event = await store.addEvent({
            actor_id: actor.id,
            message: `деактивировал(а) аккаунт участника «${target.display_name}»`
          })
          const updatedMembers = await store.getMembers()
          broadcastRealtime(env, {
            type: 'members:sync',
            members: updatedMembers,
            chapters: changedChapters,
            event
          })
          return json({ members: updatedMembers, changedChapters, event })
        }

        // ====================================================================
        // 8. Главы: создание, автотриггер, этапы, оптимистичная блокировка
        // ====================================================================

        if (path === '/api/chapters' && method === 'POST') {
          if (!hasRole(actor, 'scout')) {
            return json({ error: 'Создание глав доступно поисковикам контента и администраторам' }, 403)
          }
          const body = await readJson(req)
          const title = await store.getTitle(String(body.title_id || ''))
          if (!title) return json({ error: 'Тайтл не найден' }, 404)

          const number = Number(body.number)
          if (!Number.isInteger(number) || number < 1 || number > 99999) {
            return json({ error: 'Укажите номер главы от 1 до 99999' }, 400)
          }
          if (await store.findChapterByNumber(title.id, number)) {
            return json({ error: `Глава ${number} уже существует в этом тайтле` }, 409)
          }

          let urlInfo
          try {
            urlInfo = normalizeSourceUrl(body.source_url)
          } catch (e) {
            return json({ error: e.message }, 400)
          }
          if (urlInfo.norm) {
            const dup = await store.findChapterBySourceUrlNorm(urlInfo.norm)
            if (dup) {
              const ev = await store.addEvent({
                title_id: title.id,
                chapter_id: dup.id,
                actor_id: actor.id,
                message: `Обнаружен дубликат ссылки · Глава ${dup.number}`
              })
              broadcastRealtime(env, { type: 'event:created', event: ev })
              return json({ error: `Ссылка уже привязана к главе ${dup.number}`, duplicateChapter: dup }, 409)
            }
          }

          const stage = isAdmin(actor) && Number.isInteger(body.stage) && body.stage >= 0 && body.stage <= 3 ? body.stage : 0
          const members = (await store.getMembers()).filter(m => m.is_active)
          const pickRole = (roleKey, requestedId, fallbackSelf = false) => {
            if (isAdmin(actor) && requestedId && members.some(m => m.id === requestedId && m.roles.includes(roleKey))) {
              return requestedId
            }
            if (fallbackSelf && actor.roles.includes(roleKey)) return actor.id
            return members.find(m => m.roles.includes(roleKey))?.id || actor.id
          }

          const chapter = await store.createChapter({
            title_id: title.id,
            number,
            stage,
            due_date: /^\d{4}-\d{2}-\d{2}$/.test(body.due_date || '') ? body.due_date : isoDay(7),
            source_url: urlInfo.url,
            source_url_norm: urlInfo.norm,
            clean_ready: stage > 1,
            translation_ready: stage > 1,
            scout_id: pickRole('scout', body.scout_id, true),
            cleaner_id: pickRole('cleaner', body.cleaner_id),
            translator_id: pickRole('translator', body.translator_id),
            typesetter_id: pickRole('typesetter', body.typesetter_id),
            publisher_id: pickRole('publisher', body.publisher_id),
            paid_stages: []
          })

          const event = await store.addEvent({
            title_id: title.id,
            chapter_id: chapter.id,
            actor_id: actor.id,
            message: `Добавлена глава ${chapter.number}`
          })
          broadcastRealtime(env, { type: 'chapter:created', chapter, event })
          return json({ chapter, event }, 201)
        }

        const chapterMatch = path.match(/^\/api\/chapters\/([^/]+)$/)
        if (chapterMatch && method === 'PATCH') {
          const current = await store.getChapter(chapterMatch[1])
          if (!current) return json({ error: 'Глава не найдена' }, 404)

          const body = await readJson(req)
          if (body.version !== undefined && Number(body.version) !== current.version) {
            return json(
              {
                error: `Карточка уже была изменена другим участником (версия v${current.version})`,
                code: 'VERSION_CONFLICT',
                chapter: current
              },
              409
            )
          }

          const action = body.action || 'edit'

          // 8a. Отметка готовности клина / перевода + автотриггер в Тайпсет (СТ-03)
          if (action === 'mark') {
            const step = Number(body.step)
            const ready = Boolean(body.ready)
            if ((step !== 1 && step !== 2) || current.stage !== 1) {
              return json({ error: 'Отметки клина и перевода доступны только на этапе «Клин и Перевод»' }, 400)
            }
            if (!canMemberWorkOnStep(actor, current, step)) {
              return json({ error: 'Нет прав для отметки этого этапа' }, 403)
            }

            const patch = step === 1 ? { clean_ready: ready } : { translation_ready: ready }
            const nextClean = step === 1 ? ready : current.clean_ready
            const nextTrans = step === 2 ? ready : current.translation_ready

            let paid_stages = [...(current.paid_stages || [])]
            let updatedMember = null
            const events = []
            let toastMsg = ready ? `${STEP_NAMES[step]} готов` : 'Отметка снята'

            if (ready) {
              const xpRes = await awardStageXp(store, { ...current, paid_stages }, step)
              paid_stages = xpRes.paid_stages
              updatedMember = xpRes.member
              if (xpRes.event) events.push(xpRes.event)
              toastMsg += xpRes.bonusText
            }
            patch.paid_stages = paid_stages

            if (nextClean && nextTrans) {
              patch.stage = 2
              toastMsg = `Глава ${current.number} автоматически перешла в тайпсет` + (toastMsg.includes(' · +') ? toastMsg.slice(toastMsg.indexOf(' · +')) : '')
              const autoEv = await store.addEvent({
                title_id: current.title_id,
                chapter_id: current.id,
                actor_id: actor.id,
                message: toastMsg
              })
              events.push(autoEv)
            }

            const res = await store.updateChapterOptimistic(current.id, body.version ?? current.version, patch)
            if (res.conflict) {
              return json({ error: 'Конфликт версий карточки', code: 'VERSION_CONFLICT', chapter: res.current }, 409)
            }

            broadcastRealtime(env, {
              type: 'chapter:updated',
              chapter: res.chapter,
              member: updatedMember,
              events
            })
            return json({ chapter: res.chapter, member: updatedMember, events, message: toastMsg })
          }

          // 8b. Перенос между этапами Канбана + контроль релиза + автоархивация gzip (СТ-04, СТ-12)
          if (action === 'move') {
            const targetStage = Number(body.stage)
            if (!Number.isInteger(targetStage) || targetStage < 0 || targetStage > 4) {
              return json({ error: 'Некорректный этап' }, 400)
            }
            const oldStage = current.stage
            if (targetStage === oldStage) return json({ chapter: current, message: STAGE_NAMES[oldStage] })
            if (oldStage === 4 && !isAdmin(actor)) {
              return json({ error: 'Возврат опубликованной главы доступен только администраторам' }, 403)
            }

            const primaryStep = STAGE_TASKS[oldStage][0]
            if (!isAdmin(actor) && (!canMemberWorkOnStep(actor, current, primaryStep) || targetStage !== oldStage + 1)) {
              return json({ error: 'Недостаточно прав для переноса главы на этот этап' }, 403)
            }
            if (targetStage > oldStage + 1 || (targetStage > oldStage && oldStage === 1 && !(current.clean_ready && current.translation_ready))) {
              return json({ error: 'Завершите предыдущие этапы по порядку' }, 400)
            }
            if (targetStage === 4) {
              const chFiles = await store.getFiles(current.id)
              if (!chFiles.some(f => f.stage_index === 3)) {
                return json({ error: 'Сначала загрузите готовую вёрстку (этап «Тайпсет»)' }, 400)
              }
            }

            const patch = { stage: targetStage }
            let paid_stages = [...(current.paid_stages || [])]
            let updatedMember = null
            const events = []
            let bonusText = ''

            if (targetStage > oldStage) {
              const xpRes = await awardStageXp(store, { ...current, paid_stages }, primaryStep)
              paid_stages = xpRes.paid_stages
              updatedMember = xpRes.member
              bonusText = xpRes.bonusText
              if (xpRes.event) events.push(xpRes.event)
              if (targetStage >= 2) {
                patch.clean_ready = true
                patch.translation_ready = true
              }
            } else {
              patch.clean_ready = targetStage > 1
              patch.translation_ready = targetStage > 1
            }

            patch.paid_stages = paid_stages
            if (targetStage === 4) patch.due_date = isoDay(0)

            const res = await store.updateChapterOptimistic(current.id, body.version ?? current.version, patch)
            if (res.conflict) {
              return json({ error: 'Конфликт версий карточки', code: 'VERSION_CONFLICT', chapter: res.current }, 409)
            }

            let archivedFiles = []
            if (targetStage === 4) {
              archivedFiles = await store.archiveChapterFiles(current.id)
            }

            const msg = `Глава ${current.number} · ${STAGE_NAMES[targetStage]}${bonusText}`
            const moveEv = await store.addEvent({
              title_id: current.title_id,
              chapter_id: current.id,
              actor_id: actor.id,
              message: msg
            })
            events.push(moveEv)

            broadcastRealtime(env, {
              type: 'chapter:updated',
              chapter: res.chapter,
              member: updatedMember,
              files: archivedFiles,
              events
            })
            return json({ chapter: res.chapter, member: updatedMember, files: archivedFiles, events, message: msg })
          }

          // 8c. Настройки карточки главы (номер, срок, ссылка, назначения)
          if (!isAdmin(actor) && !(current.stage === 0 && canMemberWorkOnStep(actor, current, 0))) {
            return json({ error: 'Редактирование настроек главы доступно администраторам и назначенному поисковику' }, 403)
          }

          const patch = {}
          if (body.number !== undefined) {
            const number = Number(body.number)
            if (!Number.isInteger(number) || number < 1 || number > 99999) {
              return json({ error: 'Укажите номер главы от 1 до 99999' }, 400)
            }
            const existing = await store.findChapterByNumber(current.title_id, number)
            if (existing && existing.id !== current.id) {
              return json({ error: `Глава ${number} уже существует` }, 409)
            }
            patch.number = number
          }

          if (body.due_date !== undefined) {
            if (!/^\d{4}-\d{2}-\d{2}$/.test(String(body.due_date))) {
              return json({ error: 'Укажите корректную дату' }, 400)
            }
            patch.due_date = String(body.due_date)
          }

          if (body.source_url !== undefined) {
            let urlInfo
            try {
              urlInfo = normalizeSourceUrl(body.source_url)
            } catch (e) {
              return json({ error: e.message }, 400)
            }
            if (urlInfo.norm) {
              const dup = await store.findChapterBySourceUrlNorm(urlInfo.norm, current.id)
              if (dup) {
                const ev = await store.addEvent({
                  title_id: current.title_id,
                  chapter_id: dup.id,
                  actor_id: actor.id,
                  message: `Обнаружен дубликат ссылки · Глава ${dup.number}`
                })
                broadcastRealtime(env, { type: 'event:created', event: ev })
                return json({ error: `Ссылка уже есть в главе ${dup.number}`, duplicateChapter: dup }, 409)
              }
            }
            patch.source_url = urlInfo.url
            patch.source_url_norm = urlInfo.norm
          }

          if (isAdmin(actor)) {
            for (const field of ['scout_id', 'cleaner_id', 'translator_id', 'typesetter_id', 'publisher_id']) {
              if (body[field]) patch[field] = String(body[field])
            }
            if (body.stage !== undefined) {
              const nextStage = Number(body.stage)
              if (!Number.isInteger(nextStage) || nextStage < 0 || nextStage > 4) {
                return json({ error: 'Некорректный этап' }, 400)
              }
              if (nextStage === 4 && current.stage !== 4) {
                const chFiles = await store.getFiles(current.id)
                if (!chFiles.some(f => f.stage_index === 3)) {
                  return json({ error: 'Для публикации главы сначала загрузите вёрстку' }, 400)
                }
              }
              if (nextStage !== current.stage) {
                patch.stage = nextStage
                patch.clean_ready = nextStage > 1
                patch.translation_ready = nextStage > 1
              }
            }
          }

          const res = await store.updateChapterOptimistic(current.id, body.version ?? current.version, patch)
          if (res.conflict) {
            return json({ error: 'Конфликт версий карточки', code: 'VERSION_CONFLICT', chapter: res.current }, 409)
          }

          let archivedFiles = []
          if (res.chapter.stage === 4) {
            archivedFiles = await store.archiveChapterFiles(res.chapter.id)
          }

          const event = await store.addEvent({
            title_id: res.chapter.title_id,
            chapter_id: res.chapter.id,
            actor_id: actor.id,
            message: `Изменена глава ${res.chapter.number}`
          })
          broadcastRealtime(env, {
            type: 'chapter:updated',
            chapter: res.chapter,
            files: archivedFiles,
            events: [event]
          })
          return json({ chapter: res.chapter, files: archivedFiles, event })
        }

        if (chapterMatch && method === 'DELETE') {
          if (!isAdmin(actor)) return json({ error: 'Удаление глав доступно только администраторам' }, 403)
          const deleted = await store.deleteChapter(chapterMatch[1])
          if (!deleted) return json({ error: 'Глава не найдена' }, 404)
          const event = await store.addEvent({
            title_id: deleted.title_id,
            actor_id: actor.id,
            message: `Удалена глава ${deleted.number}`
          })
          broadcastRealtime(env, { type: 'chapter:deleted', chapterId: deleted.id, titleId: deleted.title_id, event })
          return json({ ok: true, chapterId: deleted.id, event })
        }

        // ====================================================================
        // 9. Облачные файлы, Presigned URL и антидубль SHA-256 / pHash
        // ====================================================================

        if (path === '/api/files/presign' && method === 'POST') {
          const body = await readJson(req)
          const chapter = await store.getChapter(String(body.chapterId || ''))
          if (!chapter) return json({ error: 'Глава не найдена' }, 404)

          const stageIndex = Number(body.stageIndex)
          if ((chapter.stage === 4 && !isAdmin(actor)) || !canMemberWorkOnStep(actor, chapter, stageIndex)) {
            return json({ error: 'Нет прав для загрузки файлов на этот этап' }, 403)
          }
          const maxAllowedStep = [0, 2, 3, 3, 3][chapter.stage]
          if (!isAdmin(actor) && stageIndex > maxAllowedStep) {
            return json({ error: 'Этот этап загрузки ещё не открыт' }, 400)
          }

          const metaCheck = validateUploadMetadata({
            fileName: body.fileName,
            mimeType: body.mimeType,
            sizeBytes: body.sizeBytes,
            stageIndex,
            isCover: false
          })
          if (!metaCheck.ok) return json({ error: metaCheck.reason }, 400)

          if (body.sha256) {
            const dup = await store.findFileBySha256(String(body.sha256))
            if (dup) {
              const dupChapter = await store.getChapter(dup.chapter_id)
              const ev = await store.addEvent({
                title_id: chapter.title_id,
                chapter_id: chapter.id,
                actor_id: actor.id,
                message: `Обнаружен дубликат файла · ${body.fileName}`
              })
              broadcastRealtime(env, { type: 'event:created', event: ev })
              return json(
                {
                  error: `Точный дубликат файла «${dup.file_name}» из главы ${dupChapter?.number || '?'}`,
                  code: 'DUPLICATE_SHA256'
                },
                409
              )
            }
          }

          if (body.phash && typeof body.phash === 'string' && body.phash.length === 64 && !body.forceSimilar) {
            const simMatch = await store.findSimilarFileByPhash(body.phash, 0.88)
            if (simMatch) {
              const otherChapter = await store.getChapter(simMatch.file.chapter_id)
              const pct = Math.round(simMatch.similarity * 100)
              const warnMsg = `Сходство ${pct}% с файлом ${simMatch.file.file_name} из главы ${otherChapter?.number || '?'}`
              const ev = await store.addEvent({
                title_id: chapter.title_id,
                chapter_id: chapter.id,
                actor_id: actor.id,
                message: warnMsg
              })
              broadcastRealtime(env, { type: 'event:created', event: ev })
              return json(
                {
                  error: warnMsg,
                  code: 'SIMILAR_PHASH',
                  similarity: pct,
                  matchFileName: simMatch.file.file_name,
                  matchChapterNumber: otherChapter?.number || null
                },
                409
              )
            }
          }

          const storageKey = `chapters/${chapter.id}/${Date.now()}_${crypto.randomUUID().slice(0, 8)}_${safeFileName(body.fileName)}`
          const presigned = await store.createPresignedUploadUrl(
            { storageKey, mimeType: metaCheck.mimeType, maxBytes: MAX_FILE_BYTES },
            url.origin
          )
          return json({ ...presigned, storageKey, mimeType: metaCheck.mimeType })
        }

        if (path === '/api/files/commit' && method === 'POST') {
          const body = await readJson(req)
          const chapter = await store.getChapter(String(body.chapterId || ''))
          if (!chapter) return json({ error: 'Глава не найдена' }, 404)

          const stageIndex = Number(body.stageIndex)
          if ((chapter.stage === 4 && !isAdmin(actor)) || !canMemberWorkOnStep(actor, chapter, stageIndex)) {
            return json({ error: 'Этап закрыт или недостаточно прав' }, 403)
          }

          const storageKey = String(body.storageKey || '')
          if (!storageKey.startsWith(`chapters/${chapter.id}/`)) {
            return json({ error: 'Некорректный ключ объекта' }, 400)
          }

          const metaCheck = validateUploadMetadata({
            fileName: body.fileName,
            mimeType: body.mimeType,
            sizeBytes: body.sizeBytes,
            stageIndex,
            isCover: false
          })
          if (!metaCheck.ok) return json({ error: metaCheck.reason }, 400)

          const storedBytes = await store.getObject(storageKey)
          let actualSize = metaCheck.sizeBytes
          let computedSha = body.sha256 ? String(body.sha256) : null

          if (storedBytes) {
            actualSize = storedBytes.byteLength
            const sigCheck = verifyFileSignature(storedBytes, metaCheck.ext, true)
            if (!sigCheck.ok) {
              await store.deleteObject(storageKey)
              return json({ error: sigCheck.reason }, 400)
            }
            if (!sigCheck.encrypted) {
              computedSha = await sha256Hex(storedBytes)
            }
          }

          if (computedSha) {
            const dup = await store.findFileBySha256(computedSha)
            if (dup) {
              await store.deleteObject(storageKey)
              const dupChapter = await store.getChapter(dup.chapter_id)
              return json({ error: `Дубликат файла из главы ${dupChapter?.number || '?'}` }, 409)
            }
          }

          const file = await store.createFile({
            chapter_id: chapter.id,
            stage_index: stageIndex,
            uploaded_by: actor.id,
            file_name: String(body.fileName).trim(),
            storage_key: storageKey,
            mime_type: metaCheck.mimeType,
            size_bytes: actualSize,
            sha256: computedSha,
            phash: typeof body.phash === 'string' && body.phash.length === 64 ? body.phash : null
          })

          const event = await store.addEvent({
            title_id: chapter.title_id,
            chapter_id: chapter.id,
            actor_id: actor.id,
            message: `Загружен файл ${file.file_name} · Глава ${chapter.number}`
          })
          broadcastRealtime(env, { type: 'file:created', file, event })
          return json({ file, event }, 201)
        }

        const filePresignMatch = path.match(/^\/api\/files\/([^/]+)\/presign$/)
        if (filePresignMatch && method === 'GET') {
          const file = await store.getFile(filePresignMatch[1])
          if (!file) return json({ error: 'Файл не найден' }, 404)
          const downloadUrl = await store.createPresignedDownloadUrl(
            { storageKey: file.storage_key, fileName: file.file_name, mimeType: file.mime_type },
            url.origin
          )
          return json({ downloadUrl, file })
        }

        const fileMatch = path.match(/^\/api\/files\/([^/]+)$/)
        if (fileMatch && method === 'PATCH') {
          if (!isAdmin(actor)) return json({ error: 'Редактирование метаданных файла доступно только администраторам' }, 403)
          const file = await store.getFile(fileMatch[1])
          if (!file) return json({ error: 'Файл не найден' }, 404)

          const body = await readJson(req)
          const ext = file.file_name.slice(file.file_name.lastIndexOf('.'))
          const baseName = String(body.baseName ?? file.file_name.slice(0, file.file_name.lastIndexOf('.'))).trim()
          if (!baseName || baseName.length > 100 || /[<>/\\:\x00-\x1f]/.test(baseName)) {
            return json({ error: 'Недопустимое имя файла' }, 400)
          }
          const stage_index = body.stage_index !== undefined ? Number(body.stage_index) : file.stage_index
          if (!Number.isInteger(stage_index) || stage_index < 0 || stage_index > 3) {
            return json({ error: 'Некорректный этап файла' }, 400)
          }
          if (ext.toLowerCase() === '.txt' && stage_index !== 2) {
            return json({ error: 'Для текстовых файлов (.txt) выберите этап «Перевод»' }, 400)
          }
          const chapter_id = body.chapter_id ? String(body.chapter_id) : file.chapter_id
          const targetChapter = await store.getChapter(chapter_id)
          if (!targetChapter) return json({ error: 'Целевая глава не найдена' }, 404)

          const uploaded_by = body.uploaded_by ? String(body.uploaded_by) : file.uploaded_by
          const updated = await store.updateFile(file.id, {
            file_name: baseName + ext,
            chapter_id,
            stage_index,
            uploaded_by
          })
          const event = await store.addEvent({
            title_id: targetChapter.title_id,
            chapter_id: targetChapter.id,
            actor_id: actor.id,
            message: `Изменён файл ${updated.file_name}`
          })
          broadcastRealtime(env, { type: 'file:updated', file: updated, event })
          return json({ file: updated, event })
        }

        if (fileMatch && method === 'DELETE') {
          const file = await store.getFile(fileMatch[1])
          if (!file) return json({ error: 'Файл не найден' }, 404)
          const chapter = await store.getChapter(file.chapter_id)
          if (!isAdmin(actor) && !(file.uploaded_by === actor.id && chapter && chapter.stage < 4)) {
            return json({ error: 'Удаление файла доступно только автору загрузки (до релиза) или администратору' }, 403)
          }
          await store.deleteFile(file.id)
          const event = await store.addEvent({
            title_id: chapter?.title_id || null,
            chapter_id: chapter?.id || null,
            actor_id: actor.id,
            message: `Удалён файл ${file.file_name}`
          })
          broadcastRealtime(env, { type: 'file:deleted', fileId: file.id, chapterId: file.chapter_id, event })
          return json({ ok: true, fileId: file.id, event })
        }

        // ====================================================================
        // 10. Система комментариев к главам и файлам (СТ-07, НФТ-08)
        // ====================================================================

        const chapterCommentsMatch = path.match(/^\/api\/chapters\/([^/]+)\/comments$/)
        if (chapterCommentsMatch && method === 'GET') {
          const comments = await store.getComments(chapterCommentsMatch[1])
          return json({ comments })
        }

        if (chapterCommentsMatch && method === 'POST') {
          const chapter = await store.getChapter(chapterCommentsMatch[1])
          if (!chapter) return json({ error: 'Глава не найдена' }, 404)

          const body = await readJson(req)
          const text = sanitizeCommentBody(body.body)
          if (!text || text.length > 2000) {
            return json({ error: 'Введите текст комментария (от 1 до 2000 символов)' }, 400)
          }

          let file_id = null
          if (body.file_id) {
            const linkedFile = await store.getFile(String(body.file_id))
            if (!linkedFile || linkedFile.chapter_id !== chapter.id) {
              return json({ error: 'Привязанный файл не принадлежит этой главе' }, 400)
            }
            file_id = linkedFile.id
          }

          let parent_id = null
          if (body.parent_id) {
            const parentComment = await store.getComment(String(body.parent_id))
            if (!parentComment || parentComment.chapter_id !== chapter.id) {
              return json({ error: 'Родительский комментарий не найден в этой главе' }, 400)
            }
            parent_id = parentComment.id
          }

          const comment = await store.createComment({
            chapter_id: chapter.id,
            file_id,
            author_id: actor.id,
            parent_id,
            body: text
          })
          const event = await store.addEvent({
            title_id: chapter.title_id,
            chapter_id: chapter.id,
            actor_id: actor.id,
            message: `оставил(а) комментарий к главе ${chapter.number}`
          })
          broadcastRealtime(env, { type: 'comment:created', comment, event })
          return json({ comment, event }, 201)
        }

        const commentMatch = path.match(/^\/api\/comments\/([^/]+)$/)
        if (commentMatch && method === 'PATCH') {
          const existing = await store.getComment(commentMatch[1])
          if (!existing) return json({ error: 'Комментарий не найден' }, 404)
          if (existing.author_id !== actor.id && !isAdmin(actor)) {
            return json({ error: 'Редактировать комментарий может только автор или администратор' }, 403)
          }
          const body = await readJson(req)
          const text = sanitizeCommentBody(body.body)
          if (!text || text.length > 2000) {
            return json({ error: 'Введите текст комментария (от 1 до 2000 символов)' }, 400)
          }
          const comment = await store.updateComment(existing.id, text)
          broadcastRealtime(env, { type: 'comment:updated', comment })
          return json({ comment })
        }

        if (commentMatch && method === 'DELETE') {
          const existing = await store.getComment(commentMatch[1])
          if (!existing) return json({ error: 'Комментарий не найден' }, 404)
          if (existing.author_id !== actor.id && !isAdmin(actor)) {
            return json({ error: 'Удалить комментарий может только автор или администратор' }, 403)
          }
          const removedIds = await store.deleteComment(existing.id)
          broadcastRealtime(env, {
            type: 'comment:deleted',
            chapterId: existing.chapter_id,
            removedIds
          })
          return json({ ok: true, removedIds })
        }

        // ====================================================================
        // 11. Редактирование ленты активности администратором
        // ====================================================================

        const eventMatch = path.match(/^\/api\/events\/([^/]+)$/)
        if (eventMatch && method === 'PATCH') {
          if (!isAdmin(actor)) return json({ error: 'Редактирование журнала доступно только администраторам' }, 403)
          const body = await readJson(req)
          const msg = sanitizeCommentBody(body.message).slice(0, 300)
          if (!msg) return json({ error: 'Текст события не может быть пустым' }, 400)
          const event = await store.updateEvent(eventMatch[1], msg)
          if (!event) return json({ error: 'Событие не найдено' }, 404)
          broadcastRealtime(env, { type: 'event:updated', event })
          return json({ event })
        }

        return json({ error: 'Маршрут API не найден' }, 404)
      } catch (err) {
        const status = err?.status || 500
        return json({ error: err?.message || 'Внутренняя ошибка сервера' }, status)
      }
    }
  }
}

// ASSETS подставляется при сборке scripts/build.mjs
export default createWorker(typeof ASSETS !== 'undefined' ? ASSETS : { html: '', css: '', gate: '', image: '', app: '' })
