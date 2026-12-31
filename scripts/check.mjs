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

// 4. Начальная загрузка облачного состояния (407 глав, 10 участников, комментарии)
const bootRes = await call('api/bootstrap', { token })
assert.equal(bootRes.status, 200)
const boot = await bootRes.json()
assert.equal(boot.titles.length, 1)
assert.equal(boot.members.length, 10)
assert.equal(boot.chapters.length, 407)
assert(boot.comments.length >= 2)

const title0 = boot.titles[0]
const adminVioletta = boot.members.find(m => m.display_name === 'Виолетта')
const adminOksana = boot.members.find(m => m.display_name === 'Оксана')
const pubLeonid = boot.members.find(m => m.display_name === 'Леонид')
const scoutSaveliy = boot.members.find(m => m.display_name === 'Савелий')
const cleanerRosa = boot.members.find(m => m.display_name === 'Роза')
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

// Не-админ получает 403 при попытке загрузить обложку
const forbiddenCover = await call(`api/titles/${title0.id}/cover/presign`, {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: { fileName: 'cover.png', mimeType: 'image/png', sizeBytes: validPng.byteLength }
})
assert.equal(forbiddenCover.status, 403)

// Запрещённый формат обложки (.txt) отклоняется
const badCoverFmt = await call(`api/titles/${title0.id}/cover/presign`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { fileName: 'cover.txt', mimeType: 'text/plain', sizeBytes: 50 }
})
assert.equal(badCoverFmt.status, 400)

// Админ загружает обложку через Presigned URL
const coverPresignRes = await call(`api/titles/${title0.id}/cover/presign`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { fileName: 'hero.png', mimeType: 'image/png', sizeBytes: validPng.byteLength }
})
assert.equal(coverPresignRes.status, 200)
const coverPresign = await coverPresignRes.json()
assert(coverPresign.uploadUrl.includes('/api/storage/object/'))

const coverPutRes = await call(coverPresign.uploadUrl, {
  method: 'PUT',
  rawBody: validPng,
  headers: { 'Content-Type': 'image/png' }
})
assert.equal(coverPutRes.status, 200)

const coverCommitRes = await call(`api/titles/${title0.id}/cover`, {
  method: 'PUT',
  token,
  memberId: adminVioletta.id,
  jsonBody: { storageKey: coverPresign.storageKey }
})
assert.equal(coverCommitRes.status, 200)
const updatedTitle = (await coverCommitRes.json()).title
assert(updatedTitle.cover_url && updatedTitle.cover_storage_key === coverPresign.storageKey)

// GET /cover.jpeg теперь отдаёт кастомную PNG-обложку
const servedCover = await call('cover.jpeg')
assert.equal(servedCover.status, 200)
assert.equal(servedCover.headers.get('content-type'), 'image/png')
assert.equal((await servedCover.arrayBuffer()).byteLength, validPng.byteLength)

// Сброс обложки к стандартной
const resetCoverRes = await call(`api/titles/${title0.id}/cover`, {
  method: 'DELETE',
  token,
  memberId: adminVioletta.id
})
assert.equal(resetCoverRes.status, 200)
assert.equal((await resetCoverRes.json()).title.cover_url, null)
assert.equal((await call('cover.jpeg')).headers.get('content-type'), 'image/jpeg')

// 6. Realtime SSE подписка + Система комментариев к главам и файлам (СТ-07, СТ-15)
const sseRes = await call('api/realtime', { token })
assert.equal(sseRes.status, 200)
const sseReader = sseRes.body.getReader()
const firstChunk = new TextDecoder().decode((await sseReader.read()).value)
assert(firstChunk.includes('"type":"connected"'))

const ch405 = boot.chapters.find(c => c.number === 405)
const ch405File = boot.files.find(f => f.chapter_id === ch405.id)

const createCmtRes = await call(`api/chapters/${ch405.id}/comments`, {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: { body: 'Проверил сканы <script>alert(1)</script>', file_id: ch405File.id }
})
assert.equal(createCmtRes.status, 201)
const createdCmt = (await createCmtRes.json()).comment
assert.equal(createdCmt.file_id, ch405File.id)

// Проверяем, что Realtime мгновенно доставил событие создания комментария
const rtChunk = new TextDecoder().decode((await sseReader.read()).value)
assert(rtChunk.includes('"type":"comment:created"'))
await sseReader.cancel()

// Ветка ответа (parent_id)
const replyRes = await call(`api/chapters/${ch405.id}/comments`, {
  method: 'POST',
  token,
  memberId: cleanerRosa.id,
  jsonBody: { body: 'Принято в работу!', parent_id: createdCmt.id }
})
assert.equal(replyRes.status, 201)
const replyCmt = (await replyRes.json()).comment

// Чужой не-админ не может редактировать или удалить комментарий Савелия
assert.equal(
  (await call(`api/comments/${createdCmt.id}`, {
    method: 'PATCH',
    token,
    memberId: cleanerRosa.id,
    jsonBody: { body: 'Взлом' }
  })).status,
  403
)

// Автор редактирует свой комментарий -> is_edited = true
const editCmtRes = await call(`api/comments/${createdCmt.id}`, {
  method: 'PATCH',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: { body: 'Обновлённый текст комментария' }
})
assert.equal(editCmtRes.status, 200)
assert.equal((await editCmtRes.json()).comment.is_edited, true)

// Админ удаляет родительский комментарий -> каскадно удаляется и ответ
const delCmtRes = await call(`api/comments/${createdCmt.id}`, {
  method: 'DELETE',
  token,
  memberId: adminVioletta.id
})
assert.equal(delCmtRes.status, 200)
const removedIds = (await delCmtRes.json()).removedIds
assert(removedIds.includes(createdCmt.id) && removedIds.includes(replyCmt.id))

// 7. Оптимистичная блокировка (СТ-16) и Автотриггер Клин+Перевод -> Тайпсет + XP (СТ-03, СТ-14)
const ch404 = boot.chapters.find(c => c.number === 404)
assert.equal(ch404.stage, 1)
assert.equal(ch404.translation_ready, true)
assert.equal(ch404.clean_ready, false)

const assignedCleaner = boot.members.find(m => m.id === ch404.cleaner_id)
const xpBefore = assignedCleaner.xp

const markRes = await call(`api/chapters/${ch404.id}`, {
  method: 'PATCH',
  token,
  memberId: assignedCleaner.id,
  jsonBody: { action: 'mark', step: 1, ready: true, version: ch404.version }
})
assert.equal(markRes.status, 200)
const markData = await markRes.json()
assert.equal(markData.chapter.stage, 2, 'Глава должна автоматически перейти в «Тайпсет»')
assert.equal(markData.chapter.version, ch404.version + 1)
assert.equal(markData.member.xp, xpBefore + 40, 'Должно начислиться +40 XP за клин')

// Попытка обновить со старой версией должна вернуть 409 Conflict
const staleRes = await call(`api/chapters/${ch404.id}`, {
  method: 'PATCH',
  token,
  memberId: adminVioletta.id,
  jsonBody: { action: 'edit', due_date: '2027-01-15', version: ch404.version }
})
assert.equal(staleRes.status, 409)
assert.equal((await staleRes.json()).code, 'VERSION_CONFLICT')

// 8. Антидубль нормализованного SourceUrl, SHA-256, pHash, валидация ZIP и автоархивация gzip (СТ-08..12)
const newChapRes = await call('api/chapters', {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: {
    title_id: title0.id,
    number: 408,
    source_url: 'https://www.Example.com/manga/408/?utm_source=chat&page=1#top'
  }
})
assert.equal(newChapRes.status, 201)
const ch408 = (await newChapRes.json()).chapter

// Дубликат нормализованной ссылки отклоняется
const dupUrlRes = await call('api/chapters', {
  method: 'POST',
  token,
  memberId: scoutSaveliy.id,
  jsonBody: {
    title_id: title0.id,
    number: 409,
    source_url: 'https://example.com/manga/408?page=1'
  }
})
assert.equal(dupUrlRes.status, 409)

// .txt на этапе 0 запрещён, поддельный .zip без 0x504b0304 запрещён
assert.equal(
  (await call('api/files/presign', {
    method: 'POST',
    token,
    memberId: scoutSaveliy.id,
    jsonBody: { chapterId: ch408.id, stageIndex: 0, fileName: 'notes.txt', mimeType: 'text/plain', sizeBytes: 20 }
  })).status,
  400
)

const fakeZipPresign = await (await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { chapterId: ch408.id, stageIndex: 0, fileName: 'fake.zip', mimeType: 'application/zip', sizeBytes: 12 }
})).json()
await call(fakeZipPresign.uploadUrl, { method: 'PUT', rawBody: new TextEncoder().encode('NOT_A_ZIP!!!') })
assert.equal(
  (await call('api/files/commit', {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: {
      chapterId: ch408.id,
      stageIndex: 0,
      fileName: 'fake.zip',
      mimeType: 'application/zip',
      sizeBytes: 12,
      storageKey: fakeZipPresign.storageKey
    }
  })).status,
  400
)

// Загрузка хорошо сжимаемого скана (stage 0) и файла вёрстки (stage 3), проверка SHA-256 и pHash
const compressiblePng = new Uint8Array(validPng.byteLength + 4096)
compressiblePng.set(validPng, 0)
const scanSha = createHash('sha256').update(compressiblePng).digest('hex')
const scanPhash = '10101010'.repeat(8)

const scanPresign = await (await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch408.id,
    stageIndex: 0,
    fileName: 'raw_408.png',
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
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch408.id,
    stageIndex: 0,
    fileName: 'raw_408.png',
    mimeType: 'image/png',
    sizeBytes: compressiblePng.byteLength,
    storageKey: scanPresign.storageKey,
    sha256: scanSha,
    phash: scanPhash
  }
})).json()).file
assert(committedScan.id)

// Точный дубликат по SHA-256 блокируется (409)
assert.equal(
  (await call('api/files/presign', {
    method: 'POST',
    token,
    memberId: adminVioletta.id,
    jsonBody: {
      chapterId: ch408.id,
      stageIndex: 0,
      fileName: 'copy.png',
      mimeType: 'image/png',
      sizeBytes: compressiblePng.byteLength,
      sha256: scanSha
    }
  })).status,
  409
)

// Визуально похожий скан (pHash >= 88%) возвращает предупреждение SIMILAR_PHASH
const nearPhash = '10101010'.repeat(7) + '10101000'
const simRes = await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch408.id,
    stageIndex: 3,
    fileName: 'typeset_408.png',
    mimeType: 'image/png',
    sizeBytes: validPng.byteLength,
    phash: nearPhash
  }
})
assert.equal(simRes.status, 409)
assert.equal((await simRes.json()).code, 'SIMILAR_PHASH')

// Нельзя опубликовать главу без вёрстки (stage 3)
assert.equal(
  (await call(`api/chapters/${ch408.id}`, {
    method: 'PATCH',
    token,
    memberId: adminVioletta.id,
    jsonBody: { action: 'edit', stage: 4, version: ch408.version }
  })).status,
  400
)

// С подтверждением forceSimilar загружаем вёрстку и публикуем главу -> серверная gzip-архивация!
const tsPresign = await (await call('api/files/presign', {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {
    chapterId: ch408.id,
    stageIndex: 3,
    fileName: 'typeset_408.png',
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
    chapterId: ch408.id,
    stageIndex: 3,
    fileName: 'typeset_408.png',
    mimeType: 'image/png',
    sizeBytes: validPng.byteLength,
    storageKey: tsPresign.storageKey,
    phash: nearPhash
  }
})

const pubRes = await call(`api/chapters/${ch408.id}`, {
  method: 'PATCH',
  token,
  memberId: adminVioletta.id,
  jsonBody: { action: 'edit', stage: 4, version: ch408.version }
})
assert.equal(pubRes.status, 200)
const pubData = await pubRes.json()
const archivedScan = pubData.files.find(f => f.id === committedScan.id)
assert(archivedScan?.is_archived, 'Исходник должен быть автоматически заархивирован')
assert(archivedScan.saved_bytes > 1000, 'Серверный gzip должен реально сэкономить байты')

// Скачивание заархивированного файла по Presigned URL прозрачно распаковывает gzip
const dlInfo = await (await call(`api/files/${committedScan.id}/presign`, { token, memberId: adminVioletta.id })).json()
const dlRes = await call(dlInfo.downloadUrl)
assert.equal(dlRes.status, 200)
assert.equal((await dlRes.arrayBuffer()).byteLength, compressiblePng.byteLength)

// 9. Каскадное удаление главы, её файлов и комментариев (СТ-12)
await call(`api/chapters/${ch408.id}/comments`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { body: 'Комментарий перед удалением' }
})
const delChapRes = await call(`api/chapters/${ch408.id}`, {
  method: 'DELETE',
  token,
  memberId: adminVioletta.id
})
assert.equal(delChapRes.status, 200)
const afterDelBoot = await (await call('api/bootstrap', { token })).json()
assert(!afterDelBoot.chapters.some(c => c.id === ch408.id))
assert(!afterDelBoot.files.some(f => f.chapter_id === ch408.id))
assert(!afterDelBoot.comments.some(cm => cm.chapter_id === ch408.id))

// 10. Удаление участника с переназначением задач и защита последнего администратора (ПТ-04)
const deactLeonid = await call(`api/members/${pubLeonid.id}/deactivate`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { reassignments: { publisher: adminOksana.id } }
})
assert.equal(deactLeonid.status, 200)
const deactData = await deactLeonid.json()
assert.equal(deactData.members.find(m => m.id === pubLeonid.id).is_active, false)
assert(deactData.members.find(m => m.id === adminOksana.id).roles.includes('publisher'))

// Удаляем второго админа (Оксану) с передачей роли publisher Виолетте
const deactOksana = await call(`api/members/${adminOksana.id}/deactivate`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: { reassignments: { publisher: adminVioletta.id } }
})
assert.equal(deactOksana.status, 200)

// Попытка удалить последнего оставшегося администратора (Виолетту) блокируется!
const deactLastAdmin = await call(`api/members/${adminVioletta.id}/deactivate`, {
  method: 'POST',
  token,
  memberId: adminVioletta.id,
  jsonBody: {}
})
assert.equal(deactLastAdmin.status, 400)

console.log('All cloud API, security, cover, comments, realtime, storage, and RBAC checks passed')
