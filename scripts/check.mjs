import worker from '../dist/server/index.js'
import { pbkdf2Sync, createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import vm from 'node:vm'

const makeEnv = () => {
  const salt = crypto.getRandomValues(new Uint8Array(24))
  const pw = crypto.randomUUID()
  const env = {
    TEAM_PASSWORD_RECORD:
      Buffer.from(salt).toString('base64') + '.' + pbkdf2Sync(pw, salt, 100000, 32, 'sha256').toString('base64')
  }
  return { env, pw }
}

const { env, pw } = makeEnv()

async function call(path, { method = 'GET', jsonBody, rawBody, token, memberId, headers = {}, customEnv = env } = {}) {
  const h = { ...headers }
  if (token) h['X-Session-Token'] = token
  if (memberId) h['X-Member-Id'] = memberId
  let body = rawBody
  if (jsonBody !== undefined) {
    h['Content-Type'] = 'application/json'
    body = JSON.stringify(jsonBody)
  }
  const url = path.startsWith('http') ? path : `https://example.test/${path.replace(/^\//, '')}`
  return worker.fetch(new Request(url, { method, headers: h, body }), customEnv)
}

// 1. Защита неавторизованного доступа, заголовки безопасности и строгий CSP (НФТ-06, НФТ-07)
assert.equal((await call('app.js')).status, 404)
assert.equal((await call('unlock')).status, 404)
assert.equal((await call('api/bootstrap')).status, 401)
assert.equal((await call('healthz')).status, 200)
assert.equal((await call('unlock', { method: 'POST', jsonBody: { password: 'bad' } })).status, 401)

const indexRes = await call('')
assert.equal(indexRes.status, 200)
assert.equal(indexRes.headers.get('x-frame-options'), 'DENY')
assert.equal(indexRes.headers.get('x-content-type-options'), 'nosniff')
assert.equal(indexRes.headers.get('referrer-policy'), 'no-referrer')
assert.equal(indexRes.headers.get('cache-control'), 'private, no-store')
const csp = indexRes.headers.get('content-security-policy') || ''
assert(csp.includes("script-src 'self' blob:"), 'CSP должен запрещать inline-скрипты')
assert(!csp.includes("script-src 'unsafe-inline'"))
const indexHtml = await indexRes.text()
assert(!indexHtml.includes('Виолетта'), 'До авторизации имена команды не должны раскрываться')

// 2. Защита от брутфорса / Rate Limiting (НФТ-11)
{
  const rl = makeEnv()
  for (let i = 0; i < 4; i++) {
    const r = await call('unlock', {
      method: 'POST',
      jsonBody: { password: 'wrong-' + i },
      headers: { 'cf-connecting-ip': '203.0.113.77' },
      customEnv: rl.env
    })
    assert.equal(r.status, 401)
  }
  const locked = await call('unlock', {
    method: 'POST',
    jsonBody: { password: 'wrong-5' },
    headers: { 'cf-connecting-ip': '203.0.113.77' },
    customEnv: rl.env
  })
  assert.equal(locked.status, 429)
  assert(Number(locked.headers.get('retry-after')) >= 1)
}

// 3. Вход по PBKDF2-паролю и синтаксическая валидность клиентского бандла (ПТ-01, НФТ-05)
const unlockRes = await call('unlock', { method: 'POST', jsonBody: { password: pw } })
assert.equal(unlockRes.status, 200)
const token = unlockRes.headers.get('x-session-token')
assert(token && token.includes('.'), 'Должен выдаваться подписанный сессионный токен')
assert((unlockRes.headers.get('set-cookie') || '').includes('HttpOnly'))
const appCode = await unlockRes.text()
new vm.Script(appCode)

// 4. Начальное состояние хранилища: чистое (0 глав, 0 файлов, 0 комментариев, 0 событий, 0 XP)
const bootRes = await call('api/bootstrap', { token })
assert.equal(bootRes.status, 200)
const boot = await bootRes.json()
assert.equal(boot.titles.length, 1)
assert.equal(boot.members.length, 10)
assert.equal(boot.chapters.length, 0, 'Хранилище глав должно быть пустым при старте')
assert.equal(boot.files.length, 0, 'Хранилище файлов должно быть пустым при старте')
assert.equal(boot.comments.length, 0, 'Хранилище комментариев должно быть пустым при старте')
assert.equal(boot.events.length, 0, 'Лента событий должна быть пустой при старте')
assert(boot.members.every(m => m.xp === 0), 'Начальный XP всех участников должен быть 0')

const title0 = boot.titles[0]
const adminVioletta = boot.members.find(m => m.display_name === 'Виолетта')
const adminOksana = boot.members.find(m => m.display_name === 'Оксана')
const pubLeonid = boot.members.find(m => m.display_name === 'Леонид')
const scoutSaveliy = boot.members.find(m => m.display_name === 'Савелий')
const cleanerLidiya = boot.members.find(m => m.display_name === 'Лидия')
const translatorVanessa = boot.members.find(m => m.display_name === 'Ванесса')
assert(adminVioletta.roles.includes('admin'))
assert(adminOksana.roles.includes('admin'))

// 5. Кастомная обложка главной страницы: RBAC, валидация, Presigned URL и сброс (ПТ-05, СТ-06)
const validPng = Uint8Array.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
  0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
  0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82
])

assert.equal(
  (await call(`api/titles/${title0.id}/cover/presign`, {
    method: 'POST',
    token,
    memberId: scoutSaveliy.id,
    jsonBody: { fileName: 'cover.png', mimeType: 'image/png', sizeBytes: validPng.byteLength }
  })).status,
  403
)

assert.equal(
  (await call(`api/titles/${title0.id}/cover/presign`, {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: { fileName: 'cover.txt', mimeType: 'text/plain', sizeBytes: 50 }
  })).status,
  400
)

const coverPresign = await (await call(`api/titles/${title0.id}/cover/presign`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { fileName: 'hero.png', mimeType: 'image/png', sizeBytes: validPng.byteLength }
})).json()
assert(coverPresign.uploadUrl.includes('/api/storage/object/'))

assert.equal(
  (await call(coverPresign.uploadUrl, {
    method: 'PUT',
    rawBody: validPng,
    headers: { 'Content-Type': 'image/png' }
  })).status,
  200
)

const coverCommitRes = await call(`api/titles/${title0.id}/cover`, {
  method: 'PUT',
  token,
  memberId: adminVioletta.id,
  jsonBody: { storageKey: coverPresign.storageKey }
})
assert.equal(coverCommitRes.status, 200)
const updatedTitle = (await coverCommitRes.json()).title
assert(updatedTitle.cover_url && updatedTitle.cover_storage_key === coverPresign.storageKey)

const servedCover = await call('cover.jpeg')
assert.equal(servedCover.status, 200)
assert.equal(servedCover.headers.get('content-type'), 'image/png')

const resetCoverRes = await call(`api/titles/${title0.id}/cover`, {
  method: 'DELETE',
  token,
  memberId: adminVioletta.id
})
assert.equal(resetCoverRes.status, 200)
assert.equal((await resetCoverRes.json()).title.cover_url, null)
assert.equal((await call('cover.jpeg')).headers.get('content-type'), 'image/jpeg')

// 6. Создание первой главы командой, антидубль SourceUrl, загрузка файлов, SHA-256 и pHash
const ch1Res = await call('api/chapters', {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: {
    title_id: title0.id,
    number: 1,
    source_url: 'https://www.Example.com/manga/1/?utm_source=chat&page=1#top'
  }
})
assert.equal(ch1Res.status, 201)
let ch1 = (await ch1Res.json()).chapter
assert.equal(ch1.number, 1)
assert.equal(ch1.version, 1)

// Дубликат нормализованной ссылки блокируется
assert.equal(
  (await call('api/chapters', {
    method: 'POST',
    token,
    memberId: scoutSaveliy.id,
    jsonBody: {
      title_id: title0.id,
      number: 2,
      source_url: 'https://example.com/manga/1?page=1'
    }
  })).status,
  409
)

// .txt на этапе 0 запрещён, поддельный .zip без 0x504b0304 запрещён
assert.equal(
  (await call('api/files/presign', {
    method: 'POST',
    token,
    memberId: scoutSaveliy.id,
    jsonBody: { chapterId: ch1.id, stageIndex: 0, fileName: 'notes.txt', mimeType: 'text/plain', sizeBytes: 20 }
  })).status,
  400
)

const fakeZipPresign = await (await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { chapterId: ch1.id, stageIndex: 0, fileName: 'fake.zip', mimeType: 'application/zip', sizeBytes: 12 }
})).json()
await call(fakeZipPresign.uploadUrl, { method: 'PUT', rawBody: new TextEncoder().encode('NOT_A_ZIP!!!') })
assert.equal(
  (await call('api/files/commit', {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: {
      chapterId: ch1.id,
      stageIndex: 0,
      fileName: 'fake.zip',
      mimeType: 'application/zip',
      sizeBytes: 12,
      storageKey: fakeZipPresign.storageKey
    }
  })).status,
  400
)

// Загрузка исходного скана (stage 0) через Presigned URL
const compressiblePng = new Uint8Array(validPng.byteLength + 4096)
compressiblePng.set(validPng, 0)
const scanSha = createHash('sha256').update(compressiblePng).digest('hex')
const scanPhash = '10101010'.repeat(8)

const scanPresign = await (await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: {
    chapterId: ch1.id,
    stageIndex: 0,
    fileName: 'raw_01.png',
    mimeType: 'image/png',
    sizeBytes: compressiblePng.byteLength,
    sha256: scanSha,
    phash: scanPhash
  }
})).json()
await call(scanPresign.uploadUrl, { method: 'PUT', rawBody: compressiblePng, headers: { 'Content-Type': 'image/png' } })
const committedScan = (await (await call('api/files/commit', {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: {
    chapterId: ch1.id,
    stageIndex: 0,
    fileName: 'raw_01.png',
    mimeType: 'image/png',
    sizeBytes: compressiblePng.byteLength,
    storageKey: scanPresign.storageKey,
    sha256: scanSha,
    phash: scanPhash
  }
})).json()).file
assert(committedScan.id)

// Точный дубликат SHA-256 блокируется
assert.equal(
  (await call('api/files/presign', {
    method: 'POST',
    token,
    memberId: scoutSaveliy.id,
    jsonBody: {
      chapterId: ch1.id,
      stageIndex: 0,
      fileName: 'copy.png',
      mimeType: 'image/png',
      sizeBytes: compressiblePng.byteLength,
      sha256: scanSha
    }
  })).status,
  409
)

// 7. Realtime SSE подписка + Система комментариев к главе и файлу (СТ-07, СТ-15)
const sseRes = await call('api/realtime', { token })
assert.equal(sseRes.status, 200)
const sseReader = sseRes.body.getReader()
const firstChunk = new TextDecoder().decode((await sseReader.read()).value)
assert(firstChunk.includes('"type":"connected"'))

const createCmtRes = await call(`api/chapters/${ch1.id}/comments`, {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: { body: 'Исходники главы 1 загружены <script>alert(1)</script>', file_id: committedScan.id }
})
assert.equal(createCmtRes.status, 201)
const createdCmt = (await createCmtRes.json()).comment
assert.equal(createdCmt.file_id, committedScan.id)

const rtChunk = new TextDecoder().decode((await sseReader.read()).value)
assert(rtChunk.includes('"type":"comment:created"'))
await sseReader.cancel()

const replyCmt = (await (await call(`api/chapters/${ch1.id}/comments`, {
  method: 'POST',
  token,
  memberId: cleanerLidiya.id,
  jsonBody: { body: 'Беру в клин!', parent_id: createdCmt.id }
})).json()).comment

// Чужой не-админ не может изменить комментарий Савелия
assert.equal(
  (await call(`api/comments/${createdCmt.id}`, {
    method: 'PATCH',
    token,
    memberId: cleanerLidiya.id,
    jsonBody: { body: 'Подмена' }
  })).status,
  403
)

// Автор редактирует комментарий -> is_edited = true
const editCmtRes = await call(`api/comments/${createdCmt.id}`, {
  method: 'PATCH',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: { body: 'Исходники главы 1 проверены' }
})
assert.equal(editCmtRes.status, 200)
assert.equal((await editCmtRes.json()).comment.is_edited, true)

// Админ удаляет корневой комментарий -> каскадно удаляется и ответ
const delCmtRes = await call(`api/comments/${createdCmt.id}`, {
  method: 'DELETE',
  token,
  memberId: adminVioletta.id
})
assert.equal(delCmtRes.status, 200)
const removedIds = (await delCmtRes.json()).removedIds
assert(removedIds.includes(createdCmt.id) && removedIds.includes(replyCmt.id))

// 8. Пайплайн этапов, Автотриггер Клин+Перевод -> Тайпсет, XP и Оптимистичная блокировка (СТ-03, СТ-14, СТ-16)
const moveTo1Res = await call(`api/chapters/${ch1.id}`, {
  method: 'PATCH',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: { action: 'move', stage: 1, version: ch1.version }
})
assert.equal(moveTo1Res.status, 200)
const moveTo1Data = await moveTo1Res.json()
ch1 = moveTo1Data.chapter
assert.equal(ch1.stage, 1)
assert.equal(moveTo1Data.member.xp, 20, 'Поисковик получает +20 XP')

// Отметка «Клин готов» (+40 XP)
const cleanMark = await (await call(`api/chapters/${ch1.id}`, {
  method: 'PATCH',
  token,
  memberId: ch1.cleaner_id,
  jsonBody: { action: 'mark', step: 1, ready: true, version: ch1.version }
})).json()
ch1 = cleanMark.chapter
assert.equal(ch1.stage, 1)
assert.equal(cleanMark.member.xp, 40)

// Отметка «Перевод готов» (+50 XP) -> Автотриггер в «Тайпсет» (stage 2)!
const transMark = await (await call(`api/chapters/${ch1.id}`, {
  method: 'PATCH',
  token,
  memberId: ch1.translator_id,
  jsonBody: { action: 'mark', step: 2, ready: true, version: ch1.version }
})).json()
ch1 = transMark.chapter
assert.equal(ch1.stage, 2, 'Глава должна автоматически перейти в «Тайпсет»')
assert.equal(transMark.member.xp, 50)

// Проверка оптимистичной блокировки: устаревшая версия 1 отклоняется с 409 VERSION_CONFLICT
const staleRes = await call(`api/chapters/${ch1.id}`, {
  method: 'PATCH',
  token,
  memberId: adminVioletta.id,
  jsonBody: { action: 'edit', due_date: '2027-01-15', version: 1 }
})
assert.equal(staleRes.status, 409)
assert.equal((await staleRes.json()).code, 'VERSION_CONFLICT')

// 9. Проверка pHash сходства (>= 88%), запрет публикации без вёрстки и серверная gzip-архивация (СТ-04, СТ-08, СТ-12)
const nearPhash = '10101010'.repeat(7) + '10101000'
const simRes = await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch1.id,
    stageIndex: 3,
    fileName: 'typeset_01.png',
    mimeType: 'image/png',
    sizeBytes: validPng.byteLength,
    phash: nearPhash
  }
})
assert.equal(simRes.status, 409)
assert.equal((await simRes.json()).code, 'SIMILAR_PHASH')

assert.equal(
  (await call(`api/chapters/${ch1.id}`, {
    method: 'PATCH',
    token,
    memberId: adminVioletta.id,
    jsonBody: { action: 'edit', stage: 4, version: ch1.version }
  })).status,
  400
)

const tsPresign = await (await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch1.id,
    stageIndex: 3,
    fileName: 'typeset_01.png',
    mimeType: 'image/png',
    sizeBytes: validPng.byteLength,
    phash: nearPhash,
    forceSimilar: true
  }
})).json()
await call(tsPresign.uploadUrl, { method: 'PUT', rawBody: validPng, headers: { 'Content-Type': 'image/png' } })
await call('api/files/commit', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch1.id,
    stageIndex: 3,
    fileName: 'typeset_01.png',
    mimeType: 'image/png',
    sizeBytes: validPng.byteLength,
    storageKey: tsPresign.storageKey,
    phash: nearPhash
  }
})

const pubRes = await call(`api/chapters/${ch1.id}`, {
  method: 'PATCH',
  token,
  memberId: adminVioletta.id,
  jsonBody: { action: 'edit', stage: 4, version: ch1.version }
})
assert.equal(pubRes.status, 200)
const pubData = await pubRes.json()
const archivedScan = pubData.files.find(f => f.id === committedScan.id)
assert(archivedScan?.is_archived, 'Исходник должен быть автоматически заархивирован')
assert(archivedScan.saved_bytes > 1000, 'Серверный gzip должен реально сэкономить байты')

const dlInfo = await (await call(`api/files/${committedScan.id}/presign`, { token, memberId: adminVioletta.id })).json()
const dlRes = await call(dlInfo.downloadUrl)
assert.equal(dlRes.status, 200)
assert.equal((await dlRes.arrayBuffer()).byteLength, compressiblePng.byteLength)

// 10. Каскадное удаление главы, её файлов и комментариев (СТ-12)
await call(`api/chapters/${ch1.id}/comments`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { body: 'Комментарий перед удалением' }
})
assert.equal(
  (await call(`api/chapters/${ch1.id}`, {
    method: 'DELETE',
    token,
    memberId: adminVioletta.id
  })).status,
  200
)
const afterDelBoot = await (await call('api/bootstrap', { token })).json()
assert.equal(afterDelBoot.chapters.length, 0)
assert.equal(afterDelBoot.files.length, 0)
assert.equal(afterDelBoot.comments.length, 0)

// 11. Удаление участника с переназначением ролей и защита последнего администратора (ПТ-04)
assert.equal(
  (await call(`api/members/${pubLeonid.id}/deactivate`, {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: { reassignments: { publisher: adminOksana.id } }
  })).status,
  200
)
assert.equal(
  (await call(`api/members/${adminOksana.id}/deactivate`, {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: { reassignments: { publisher: adminVioletta.id } }
  })).status,
  200
)
assert.equal(
  (await call(`api/members/${adminVioletta.id}/deactivate`, {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: {}
  })).status,
  400
)

console.log('All cloud API, clean storage, security, cover, comments, realtime, and RBAC checks passed')
