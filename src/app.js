// ============================================================================
// src/app.js · Облачный клиент bakamachi (Realtime SSE, Presigned Storage,
// кастомная обложка с превью, древовидные комментарии, оптимистичная
// блокировка, Web Worker pHash/SHA-256, AES-GCM и строгий CSP без inline-JS)
// ============================================================================

;(() => {
  const $ = (s, root = document) => root.querySelector(s)
  const $$ = (s, root = document) => Array.from(root.querySelectorAll(s))
  const main = $('main')
  const header = $('header')
  const dlg = $('dialog')
  const toast = $('#toast')

  let sessionToken = window.__BAKAMACHI_SESSION || null
  delete window.__BAKAMACHI_SESSION

  const paths = {
    board: 'M4 4h16v16H4z M9 4v16m6-16v16',
    folder: 'M2 6q0-2 2-2h6l2 3h8q2 0 2 2v10H2z',
    team: 'M15 20v-2a6 5 0 0 0-12 0v2 M9 3a4 4 0 1 0 .01 0 M16 4q6 3 0 7m2 3q4 1 4 6',
    pulse: 'M2 12h5l3-9 4 18 3-9h5',
    bell: 'M4 17h16l-2-4V9a6 6 0 0 0-12 0v4zM10 21h4M12 2v1',
    down: 'M6 9l6 6 6-6',
    dots: 'M5 12h.2M12 12h.2M19 12h.2',
    plus: 'M12 5v14M5 12h14',
    list: 'M8 6h13M8 12h13M8 18h13M3 6h.5M3 12h.5M3 18h.5',
    filter: 'M3 7h3m4 0h11M3 17h11m4 0h3M6 5h4v4H6zM14 15h4v4h-4z',
    search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',
    pen: 'M4 16L17 3l4 4L8 20l-5 1zM14 6l4 4',
    type: 'M4 7V4h16v3M12 4v16M8 20h8',
    eye: 'M2 12Q12 -3 22 12 12 27 2 12M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
    ok: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7 12l3 3 7-7',
    calendar: 'M3 5h18v16H3zM7 3v4m10-4v4M3 10h18',
    clip: 'M20 11L11 20a6 6 0 0 1-8-8L13 2a4 4 0 0 1 6 6L9 18a2 2 0 0 1-3-3l9-9',
    chat: 'M4 5h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9l-5 4v-4H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z',
    image: 'M3 5h18v14H3zM8.5 10a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3zM21 15l-5-5-8 9',
    trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13',
    lock: 'M6 11h12v9H6zM8 11V7a4 4 0 0 1 8 0v4',
    x: 'M5 5l14 14M5 19L19 5',
    download: 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
    settings: 'M4 6h16M4 12h16M4 18h16'
  }

  const icon = k =>
    `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${k === 'dots' ? 3.4 : 1.85}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[k]}"/></svg>`

  const ROLE_KEYS = ['admin', 'scout', 'cleaner', 'translator', 'typesetter', 'publisher']
  const ROLE_LABELS = {
    admin: 'Администратор',
    scout: 'Поисковик контента',
    cleaner: 'Клинер',
    translator: 'Переводчик',
    typesetter: 'Тайпер',
    publisher: 'Публикатор'
  }
  const STEP_ROLES = ['scout', 'cleaner', 'translator', 'typesetter', 'publisher']
  const STEP_FIELDS = ['scout_id', 'cleaner_id', 'translator_id', 'typesetter_id', 'publisher_id']
  const STEP_NAMES = ['Исходники', 'Клин', 'Перевод', 'Тайпсет', 'Публикация']
  const STAGES = ['Поиск / Исходники', 'Клин и Перевод', 'Тайпсет', 'Проверка / Релиз', 'Опубликовано']
  const STAGE_COLORS = ['#73baff', '#b194ff', '#f4ac62', '#ee91cd', '#53d7a1']
  const STAGE_ICONS = ['search', 'pen', 'type', 'eye', 'ok']
  const STAGE_TASKS = [[0], [1, 2], [3], [4], [4]]
  const NAV_ITEMS = ['Доска', 'Файлы', 'Команда', 'Активность']
  const NAV_ICONS = ['board', 'folder', 'team', 'pulse']

  const esc = t =>
    String(t ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')

  const escMultiline = t => esc(t).replaceAll('\n', '<br>')

  const todayIso = (offset = 0) => {
    const d = new Date()
    d.setDate(d.getDate() + offset)
    return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-')
  }

  const fmtDate = d => {
    if (!d) return '—'
    const iso = d.length === 10 ? `${d}T12:00:00` : d
    return new Date(iso).toLocaleDateString('ru', { day: 'numeric', month: 'short' })
  }

  const fmtDateTime = iso =>
    new Date(iso).toLocaleString('ru', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })

  const fmtBytes = n =>
    n >= 1048576 ? (n / 1048576).toFixed(1) + ' МБ' : n >= 1024 ? (n / 1024).toFixed(1) + ' КБ' : (n || 0) + ' Б'

  const fileCategory = f =>
    f.file_name.toLowerCase().endsWith('.txt')
      ? 'Текст'
      : f.file_name.toLowerCase().endsWith('.zip')
        ? 'Архивы'
        : 'Сканы'

  // Централизованное облачное состояние на клиенте
  const state = {
    titles: [],
    members: [],
    chapters: [],
    files: [],
    comments: [],
    events: [],
    userId: null,
    titleId: null,
    page: 0,
    filterWho: '',
    filterStage: '',
    filterQuery: '',
    filterRole: '',
    filterKind: '',
    filterArchive: '',
    listMode: false,
    showAllPublished: false,
    unread: false,
    netOnline: navigator.onLine !== false,
    openModalType: null,
    openChapterId: null,
    commentReplyToId: null,
    commentFileFilter: '',
    commentSelectedFileId: '',
    editingCommentId: null,
    pendingCoverFile: null,
    pendingCoverPreviewUrl: null,
    dragCardId: null
  }

  let toastTimer = null
  let sse = null
  let reconnectTimer = null
  const tabChannel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('bakamachi-cloud-v5') : null

  // ==========================================================================
  // Web Worker для фонового расчёта SHA-256 и 64-бит DCT pHash (НФТ-12)
  // ==========================================================================

  let hashWorker = null
  const workerCallbacks = new Map()
  let workerSeq = 0

  function initHashWorker() {
    if (hashWorker || typeof Worker === 'undefined') return
    const workerSrc = `
      const cos = Array.from({ length: 8 }, (_, u) =>
        Array.from({ length: 32 }, (_, x) => Math.cos(((2 * x + 1) * u * Math.PI) / 64))
      );
      self.onmessage = async (e) => {
        const { id, buffer, mime } = e.data;
        try {
          const digest = await crypto.subtle.digest('SHA-256', buffer);
          const sha256 = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
          let phash = null;
          if (mime && mime.startsWith('image/') && typeof OffscreenCanvas !== 'undefined' && typeof createImageBitmap === 'function') {
            const blob = new Blob([buffer], { type: mime });
            const bmp = await createImageBitmap(blob);
            const can = new OffscreenCanvas(32, 32);
            const ctx = can.getContext('2d');
            ctx.drawImage(bmp, 0, 0, 32, 32);
            bmp.close();
            const data = ctx.getImageData(0, 0, 32, 32).data;
            const coeff = [];
            for (let u = 0; u < 8; u++) {
              for (let v = 0; v < 8; v++) {
                let s = 0;
                for (let k = 0; k < 1024; k++) {
                  s += (0.299 * data[4 * k] + 0.587 * data[4 * k + 1] + 0.114 * data[4 * k + 2]) * cos[u][k % 32] * cos[v][k >> 5];
                }
                coeff.push(s);
              }
            }
            const med = coeff.slice(1).sort((a, b) => a - b)[31];
            phash = coeff.map(x => +(x > med)).join('');
          }
          self.postMessage({ id, sha256, phash });
        } catch (err) {
          self.postMessage({ id, error: err?.message || 'hash_error' });
        }
      };
    `
    try {
      const url = URL.createObjectURL(new Blob([workerSrc], { type: 'application/javascript' }))
      hashWorker = new Worker(url)
      hashWorker.onmessage = e => {
        const cb = workerCallbacks.get(e.data.id)
        if (cb) {
          workerCallbacks.delete(e.data.id)
          cb(e.data)
        }
      }
    } catch {
      hashWorker = null
    }
  }

  async function computeMainThreadPhash(file) {
    const im = await createImageBitmap(file)
    const can = document.createElement('canvas')
    can.width = can.height = 32
    const ctx = can.getContext('2d')
    ctx.drawImage(im, 0, 0, 32, 32)
    im.close()
    const data = ctx.getImageData(0, 0, 32, 32).data
    const cos = Array.from({ length: 8 }, (_, u) =>
      Array.from({ length: 32 }, (_, x) => Math.cos(((2 * x + 1) * u * Math.PI) / 64))
    )
    const coeff = []
    for (let u = 0; u < 8; u++) {
      for (let v = 0; v < 8; v++) {
        let s = 0
        for (let k = 0; k < 1024; k++) {
          s += (0.299 * data[4 * k] + 0.587 * data[4 * k + 1] + 0.114 * data[4 * k + 2]) * cos[u][k % 32] * cos[v][k >> 5]
        }
        coeff.push(s)
      }
    }
    const med = coeff.slice(1).sort((a, b) => a - b)[31]
    return coeff.map(x => +(x > med)).join('')
  }

  async function hashFileOffThread(file, arrayBuffer) {
    initHashWorker()
    if (hashWorker) {
      const copy = arrayBuffer.slice(0)
      const res = await new Promise(resolve => {
        const id = ++workerSeq
        workerCallbacks.set(id, resolve)
        hashWorker.postMessage({ id, buffer: copy, mime: file.type }, [copy])
      })
      if (!res.error) {
        let phash = res.phash
        if (!phash && file.type.startsWith('image/')) {
          phash = await computeMainThreadPhash(file).catch(() => null)
        }
        return { sha256: res.sha256, phash }
      }
    }
    const digest = await crypto.subtle.digest('SHA-256', arrayBuffer)
    const sha256 = Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('')
    const phash = file.type.startsWith('image/') ? await computeMainThreadPhash(file).catch(() => null) : null
    return { sha256, phash }
  }

  // Клиентское шифрование/дешифрование вложений AES-GCM 256-bit (НФТ-10)
  async function deriveAesKey(passphrase, salt) {
    const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey'])
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
  }

  async function encryptBytesAesGcm(plainBuffer, passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const key = await deriveAesKey(passphrase, salt)
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBuffer))
    const magic = new TextEncoder().encode('BAKAENC1')
    const out = new Uint8Array(8 + 16 + 12 + cipher.byteLength)
    out.set(magic, 0)
    out.set(salt, 8)
    out.set(iv, 24)
    out.set(cipher, 36)
    return out
  }

  function isEncryptedBytes(u8) {
    if (u8.byteLength < 52) return false
    const magic = 'BAKAENC1'
    for (let i = 0; i < 8; i++) if (u8[i] !== magic.charCodeAt(i)) return false
    return true
  }

  async function decryptBytesAesGcm(u8, passphrase) {
    const salt = u8.slice(8, 24)
    const iv = u8.slice(24, 36)
    const cipher = u8.slice(36)
    const key = await deriveAesKey(passphrase, salt)
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher))
  }

  // ==========================================================================
  // Сетевой слой API, тосты и индикатор сети
  // ==========================================================================

  function tell(msg) {
    if (!msg) return
    clearTimeout(toastTimer)
    ;(dlg.open ? dlg : document.body).append(toast)
    toast.textContent = msg
    toast.style.display = 'block'
    toastTimer = setTimeout(() => {
      toast.style.display = 'none'
    }, 4000)
  }

  function setNetworkStatus(online) {
    if (state.netOnline === online) return
    state.netOnline = online
    const badge = $('#netBadge')
    if (badge) {
      badge.className = 'netStatus' + (online ? '' : ' reconnecting')
      badge.innerHTML = `<span class="netDot"></span><span class="netText">${online ? 'Онлайн' : 'Переподключение…'}</span>`
    }
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) }
    if (sessionToken) headers['X-Session-Token'] = sessionToken
    if (state.userId) headers['X-Member-Id'] = state.userId
    if (options.json !== undefined) {
      headers['Content-Type'] = 'application/json'
    }
    let res
    try {
      res = await fetch(path, {
        method: options.method || 'GET',
        headers,
        body: options.json !== undefined ? JSON.stringify(options.json) : options.body,
        cache: 'no-store'
      })
      setNetworkStatus(true)
    } catch {
      setNetworkStatus(false)
      throw new Error('Ошибка сети: проверьте подключение к серверу')
    }

    const updatedToken = res.headers.get('x-session-token')
    if (updatedToken) sessionToken = updatedToken

    if (res.status === 401) {
      logoutLocal()
      throw new Error('Сессия истекла. Войдите снова.')
    }
    if (res.status === 413 || res.status === 507) {
      const d = await res.json().catch(() => null)
      throw new Error(d?.error || 'Превышена квота или лимит размера хранилища')
    }

    const data = await res.json().catch(() => ({}))
    if (!res.ok) {
      const err = new Error(data?.error || `Ошибка запроса (${res.status})`)
      err.status = res.status
      err.payload = data
      throw err
    }
    return data
  }

  // ==========================================================================
  // Вспомогательные селекторы состояния
  // ==========================================================================

  const currentUser = () => state.members.find(m => m.id === state.userId && m.is_active) || null
  const isAdmin = () => Boolean(currentUser()?.roles?.includes('admin'))
  const hasRole = r => Boolean(currentUser()?.roles?.includes(r) || isAdmin())
  const memberById = id => state.members.find(m => m.id === id) || null
  const memberName = id => memberById(id)?.display_name || 'Удалённый участник'
  const memberRolesLabel = m => (m?.roles || []).map(r => ROLE_LABELS[r] || r).join(', ')
  const currentTitle = () => state.titles.find(t => t.id === state.titleId) || state.titles[0] || null
  const titleChapters = () =>
    state.chapters
      .filter(c => c.title_id === currentTitle()?.id)
      .sort((a, b) => b.number - a.number)
  const chapterById = id => state.chapters.find(c => c.id === id) || null
  const chapterFiles = cid => state.files.filter(f => f.chapter_id === cid)
  const chapterComments = cid =>
    state.comments
      .filter(cm => cm.chapter_id === cid)
      .sort((a, b) => a.created_at.localeCompare(b.created_at))

  function canWorkStep(chapter, stepIdx) {
    const u = currentUser()
    if (!u || !chapter) return false
    if (isAdmin()) return true
    const roleKey = STEP_ROLES[stepIdx]
    return u.roles.includes(roleKey) && chapter[STEP_FIELDS[stepIdx]] === u.id
  }

  function stepCompleted(chapter, stepIdx) {
    if (stepIdx === 0) return chapter.stage > 0
    if (stepIdx === 1) return chapter.stage > 1 || Boolean(chapter.clean_ready)
    if (stepIdx === 2) return chapter.stage > 1 || Boolean(chapter.translation_ready)
    if (stepIdx === 3) return chapter.stage > 2
    return chapter.stage > 3
  }

  // ==========================================================================
  // Realtime-синхронизация (SSE + BroadcastChannel · СТ-15)
  // ==========================================================================

  function upsertById(list, item) {
    if (!item?.id) return
    const idx = list.findIndex(x => x.id === item.id)
    if (idx >= 0) list[idx] = item
    else list.push(item)
  }

  function pushEvent(ev) {
    if (!ev?.id) return
    const idx = state.events.findIndex(x => x.id === ev.id)
    if (idx >= 0) state.events[idx] = ev
    else {
      state.events.unshift(ev)
      if (state.page !== 3) state.unread = true
    }
  }

  function applyRealtimePayload(msg, fromBroadcast = false) {
    if (!msg || !msg.type || msg.type === 'connected') return
    if (!fromBroadcast && tabChannel) {
      try { tabChannel.postMessage(msg) } catch {}
    }

    switch (msg.type) {
      case 'title:created':
      case 'title:updated':
        upsertById(state.titles, msg.title)
        if (!state.titleId && msg.title) state.titleId = msg.title.id
        if (msg.event) pushEvent(msg.event)
        break

      case 'member:created':
        upsertById(state.members, msg.member)
        if (msg.event) pushEvent(msg.event)
        break

      case 'members:sync':
        if (Array.isArray(msg.members)) state.members = msg.members
        if (Array.isArray(msg.chapters)) msg.chapters.forEach(ch => upsertById(state.chapters, ch))
        if (msg.event) pushEvent(msg.event)
        if (state.userId && !currentUser()) {
          state.userId = null
          dlg.close()
        }
        break

      case 'chapter:created':
      case 'chapter:updated':
        upsertById(state.chapters, msg.chapter)
        if (msg.member) upsertById(state.members, msg.member)
        if (Array.isArray(msg.files)) msg.files.forEach(f => upsertById(state.files, f))
        if (msg.event) pushEvent(msg.event)
        if (Array.isArray(msg.events)) msg.events.forEach(pushEvent)
        break

      case 'chapter:deleted':
        state.chapters = state.chapters.filter(c => c.id !== msg.chapterId)
        state.files = state.files.filter(f => f.chapter_id !== msg.chapterId)
        state.comments = state.comments.filter(cm => cm.chapter_id !== msg.chapterId)
        if (msg.event) pushEvent(msg.event)
        if (state.openChapterId === msg.chapterId && dlg.open) {
          dlg.close()
          tell('Открытая глава была удалена администратором')
        }
        break

      case 'file:created':
      case 'file:updated':
        upsertById(state.files, msg.file)
        if (msg.event) pushEvent(msg.event)
        break

      case 'file:deleted':
        state.files = state.files.filter(f => f.id !== msg.fileId)
        state.comments.forEach(cm => {
          if (cm.file_id === msg.fileId) cm.file_id = null
        })
        if (msg.event) pushEvent(msg.event)
        break

      case 'comment:created':
      case 'comment:updated':
        upsertById(state.comments, msg.comment)
        if (msg.event) pushEvent(msg.event)
        break

      case 'comment:deleted':
        if (Array.isArray(msg.removedIds)) {
          const rm = new Set(msg.removedIds)
          state.comments = state.comments.filter(cm => !rm.has(cm.id))
        }
        break

      case 'event:created':
      case 'event:updated':
        pushEvent(msg.event)
        break
    }

    render()
    refreshOpenModalSafely()
  }

  function refreshOpenModalSafely() {
    if (!dlg.open) return
    const activeEl = document.activeElement
    const isTypingInDialog =
      activeEl &&
      dlg.contains(activeEl) &&
      (activeEl.tagName === 'TEXTAREA' || (activeEl.tagName === 'INPUT' && activeEl.type !== 'checkbox' && activeEl.type !== 'file'))

    if (state.openModalType === 'chapter' && state.openChapterId) {
      const ch = chapterById(state.openChapterId)
      if (!ch) return
      if (isTypingInDialog) {
        const treeBox = $('#commentTreeBox', dlg)
        if (treeBox) treeBox.innerHTML = renderCommentsListHtml(ch.id)
        const filesBox = $('#chapterFilesBox', dlg)
        if (filesBox) filesBox.innerHTML = renderChapterFilesHtml(ch)
        return
      }
      openChapterDetail(ch.id, true)
    } else if (state.openModalType === 'notifications' && !isTypingInDialog) {
      openNotifications()
    }
  }

  function connectRealtime() {
    if (sse) {
      try { sse.close() } catch {}
      sse = null
    }
    clearTimeout(reconnectTimer)
    const q = sessionToken ? `?token=${encodeURIComponent(sessionToken)}` : ''
    try {
      sse = new EventSource(`/api/realtime${q}`)
      sse.onopen = () => setNetworkStatus(true)
      sse.onmessage = e => {
        setNetworkStatus(true)
        try {
          applyRealtimePayload(JSON.parse(e.data))
        } catch {}
      }
      sse.onerror = () => {
        setNetworkStatus(false)
        try { sse.close() } catch {}
        sse = null
        reconnectTimer = setTimeout(async () => {
          try {
            await syncBootstrap()
            connectRealtime()
          } catch {
            connectRealtime()
          }
        }, 2500)
      }
    } catch {
      setNetworkStatus(false)
    }
  }

  if (tabChannel) {
    tabChannel.onmessage = e => applyRealtimePayload(e.data, true)
  }
  window.addEventListener('online', async () => {
    try {
      await syncBootstrap()
      connectRealtime()
    } catch {}
  })
  window.addEventListener('offline', () => setNetworkStatus(false))

  async function syncBootstrap() {
    const snap = await api('/api/bootstrap')
    state.titles = snap.titles || []
    state.members = snap.members || []
    state.chapters = snap.chapters || []
    state.files = snap.files || []
    state.comments = snap.comments || []
    state.events = snap.events || []
    if (!state.titleId || !state.titles.some(t => t.id === state.titleId)) {
      state.titleId = state.titles[0]?.id || null
    }
    render()
  }

  // ==========================================================================
  // Модальные окна
  // ==========================================================================

  function revokeCoverPreview() {
    if (state.pendingCoverPreviewUrl) {
      URL.revokeObjectURL(state.pendingCoverPreviewUrl)
      state.pendingCoverPreviewUrl = null
    }
    state.pendingCoverFile = null
  }

  function popup(title, bodyHtml, { wide = false, modalType = 'generic', preserveScroll = false } = {}) {
    const prevScroll = preserveScroll ? dlg.scrollTop : 0
    document.body.append(toast)
    toast.style.display = 'none'
    state.openModalType = modalType
    dlg.className = wide ? 'wide' : ''
    dlg.innerHTML =
      `<div class="row"><h2>${esc(title)}</h2>` +
      `<button type="button" class="bare" aria-label="Закрыть" data-action="close-dialog">${icon('x')}</button></div>` +
      bodyHtml
    if (!dlg.open) dlg.showModal()
    dlg.scrollTop = prevScroll
  }

  dlg.addEventListener('close', () => {
    state.openModalType = null
    state.openChapterId = null
    state.editingCommentId = null
    revokeCoverPreview()
    document.body.append(toast)
  })

  dlg.addEventListener('click', e => {
    if (e.target === dlg) {
      const rect = dlg.getBoundingClientRect()
      if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) {
        dlg.close()
      }
    }
  })

  // ==========================================================================
  // Рендеринг экранов
  // ==========================================================================

  function renderProfileChooser() {
    header.innerHTML = ''
    const activeMembers = state.members.filter(m => m.is_active)
    main.innerHTML =
      `<section class="choose">` +
      `<div class="logo"><svg viewBox="0 0 36 36" aria-hidden="true"><path fill="#b999ff" d="M3 31V16a15 15 0 0 1 30 0v15q0 5-5 2l-5-3-5 4-6-4-5 3q-4 3-4-2"/><g fill="#191725"><ellipse cx="13" cy="16" rx="2.4" ry="3.7"/><ellipse cx="23" cy="16" rx="2.4" ry="3.7"/></g></svg>bakamachi</div>` +
      `<h2>Выберите профиль участника</h2>` +
      `<div class="grid">` +
      activeMembers
        .map(m => {
          const adminBadge = m.roles.includes('admin') ? `<span class="badgeAdmin">Админ</span>` : ''
          return `<button type="button" class="panel" data-action="select-member" data-id="${esc(m.id)}"><strong>${esc(m.display_name)}</strong>${adminBadge}<small>${esc(memberRolesLabel(m))} · ${m.xp} XP</small></button>`
        })
        .join('') +
      `</div>` +
      `<button type="button" class="bare full" data-action="logout">Выйти из сессии</button>` +
      `</section>`
  }

  function renderHeader() {
    const u = currentUser()
    const primaryRole = ROLE_LABELS[u.roles[0]] || 'Участник'
    header.innerHTML =
      `<div class="wrap">` +
      `<div class="logo"><svg viewBox="0 0 36 36" aria-hidden="true"><path fill="#a580ff" d="M3 31V16a15 15 0 0 1 30 0v15q0 5-5 2l-5-3-5 4-6-4-5 3q-4 3-4-2"/><g fill="#191725"><ellipse cx="13" cy="16" rx="2.4" ry="3.7"/><ellipse cx="23" cy="16" rx="2.4" ry="3.7"/></g></svg>bakamachi</div>` +
      `<nav>` +
      NAV_ITEMS.map(
        (label, idx) =>
          `<button type="button" class="${state.page === idx ? 'active' : ''}" data-action="nav" data-page="${idx}">${icon(NAV_ICONS[idx])}${label}</button>`
      ).join('') +
      `</nav>` +
      `<aside>` +
      `<div id="netBadge" class="netStatus${state.netOnline ? '' : ' reconnecting'}" role="status"><span class="netDot"></span><span class="netText">${state.netOnline ? 'Онлайн' : 'Переподключение…'}</span></div>` +
      `<button type="button" aria-label="Уведомления" class="bare bell ${state.unread ? 'unread' : ''}" data-action="open-notifications">${icon('bell')}</button>` +
      `<button type="button" class="bare profile" data-action="open-profile"><span>${esc(u.display_name)}<small>${esc(primaryRole)}</small></span>${icon('down')}</button>` +
      `</aside></div>`
  }

  function renderCardHtml(c) {
    const assignees = STAGE_TASKS[c.stage].map(stepIdx => memberName(c[STEP_FIELDS[stepIdx]]))
    const finished = c.stage === 4
    const today = todayIso(0)
    const tomorrow = todayIso(1)
    const dateCls = finished ? 'done' : c.due_date < today ? 'late' : c.due_date <= tomorrow ? 'due' : ''
    const when = finished
      ? fmtDate(c.due_date)
      : c.due_date === today
        ? 'Сегодня'
        : c.due_date === tomorrow
          ? 'Завтра'
          : fmtDate(c.due_date)

    const fCount = chapterFiles(c.id).length
    const cCount = chapterComments(c.id).length
    const canDrag = isAdmin() || (c.stage !== 1 && c.stage < 4 && canWorkStep(c, STAGE_TASKS[c.stage][0]))

    const checksHtml =
      c.stage === 1
        ? [1, 2]
            .map(stepIdx => {
              const checked = stepIdx === 1 ? c.clean_ready : c.translation_ready
              const allowed = canWorkStep(c, stepIdx)
              return (
                `<label class="row check" data-stop-click="1">` +
                `<input type="checkbox" ${checked ? 'checked' : ''} ${allowed ? '' : 'disabled'} data-change="mark-ready" data-id="${esc(c.id)}" data-step="${stepIdx}">` +
                `${STEP_NAMES[stepIdx]} готов</label>`
              )
            })
            .join('')
        : ''

    return (
      `<article class="card" tabindex="0" draggable="${canDrag}" data-card-id="${esc(c.id)}" data-stage="${c.stage}">` +
      `<div class="row between"><strong>Глава ${c.number}</strong>` +
      `<span class="row"><span class="verBadge" title="Версия карточки">v${c.version}</span>` +
      `<button type="button" class="more" aria-label="Открыть главу ${c.number}" data-action="detail" data-id="${esc(c.id)}">${icon('dots')}</button></span></div>` +
      (state.listMode ? `<span style="color:${STAGE_COLORS[c.stage]}">${STAGES[c.stage]}</span>` : '') +
      `<div class="row meta between"><span class="info ${dateCls}">${icon(finished ? 'ok' : 'calendar')}${finished ? 'Выпущена ' : ''}${when}</span></div>` +
      checksHtml +
      `<div class="row between bottom">` +
      `<div class="faces">${esc(assignees.join(' · '))}</div>` +
      `<span class="counters">` +
      `<span class="info" title="Комментарии">${icon('chat')}${cCount}</span>` +
      `<span class="info" title="Файлы">${icon('clip')}${fCount}</span>` +
      `</span></div></article>`
    )
  }

  function renderBoardPage() {
    const title = currentTitle()
    const all = titleChapters()
    const doneCount = all.filter(c => c.stage === 4).length
    const pct = all.length ? Math.round((doneCount * 100) / all.length) : 0
    const q = state.filterQuery.trim()

    const visible = all.filter(c => {
      if (state.filterWho && !STEP_FIELDS.some(f => c[f] === state.filterWho)) return false
      if (state.filterStage !== '' && c.stage !== Number(state.filterStage)) return false
      if (q && !String(c.number).includes(q)) return false
      return true
    })

    const coverCssUrl = title?.cover_url ? `url("${encodeURI(title.cover_url)}")` : `url("/cover.jpeg")`

    const lanesHtml = STAGES.map((stageName, stageIdx) => {
      if (state.filterStage !== '' && Number(state.filterStage) !== stageIdx) return ''
      const arr = visible.filter(c => c.stage === stageIdx)
      const collapse = stageIdx === 4 && !state.showAllPublished && arr.length > 3
      const shown = collapse ? arr.slice(0, 3) : arr

      let footerBtn = ''
      if (stageIdx === 4 && arr.length > 3) {
        footerBtn = `<button type="button" class="add" data-action="toggle-published">${state.showAllPublished ? 'Свернуть' : `Ещё ${arr.length - 3}`}</button>`
      } else if (stageIdx === 0 && hasRole('scout')) {
        footerBtn = `<button type="button" class="add" data-action="open-chapter-form">${icon('plus')}Добавить главу</button>`
      }

      return (
        `<section class="lane" style="--c:${STAGE_COLORS[stageIdx]}" data-lane="${stageIdx}">` +
        `<div class="row laneTitle">${icon(STAGE_ICONS[stageIdx])}${stageName}<span class="count">${arr.length}</span></div>` +
        shown.map(renderCardHtml).join('') +
        footerBtn +
        `</section>`
      )
    }).join('')

    const hasFilters = Boolean(state.filterWho || state.filterStage !== '' || q)

    return (
      `<section class="hero" style="--cover-url:${esc(coverCssUrl)}">` +
      `<div class="heroTop">` +
      `<span class="pill">${all.length > doneCount ? 'В работе' : doneCount ? 'Завершено' : 'Подготовка'}</span>` +
      `<div class="heroActions">` +
      (isAdmin()
        ? `<button type="button" class="heroBtn" data-action="open-cover">${icon('image')}Обложка</button>`
        : '') +
      `<button type="button" class="heroBtn" aria-label="Тайтлы" data-action="open-titles">${icon('dots')}Тайтлы</button>` +
      `</div></div>` +
      `<h1>${esc(title?.name || 'Проект')}</h1>` +
      `<div class="stats"><div class="row between"><span><b>${doneCount}</b> из <b>${all.length}</b> опубликовано　·　<b>${all.length - doneCount}</b> в работе</span><b>${pct}%</b></div>` +
      `<div class="track"><div style="width:${pct}%"></div></div></div>` +
      `</section>` +
      `<div class="toolbar">` +
      `<h2>Доска глав</h2>` +
      `<input type="search" class="searchBox" placeholder="Глава №…" aria-label="Поиск по номеру главы" value="${esc(state.filterQuery)}" data-input="search-chapter">` +
      `<div class="toggle">` +
      `<button type="button" title="Канбан" class="${!state.listMode ? 'on' : ''}" data-action="view-mode" data-list="0">${icon('board')}</button>` +
      `<button type="button" title="Список" class="${state.listMode ? 'on' : ''}" data-action="view-mode" data-list="1">${icon('list')}</button>` +
      `</div>` +
      `<button type="button" data-action="open-filters">${icon('filter')}Фильтры${hasFilters ? ' •' : ''}</button>` +
      (hasRole('scout')
        ? `<button type="button" class="primary" data-action="open-chapter-form">${icon('plus')}Новая глава</button>`
        : '') +
      `</div>` +
      (state.listMode
        ? `<div class="list">${visible.map(renderCardHtml).join('')}</div>`
        : `<div class="board">${lanesHtml}</div>`) +
      (!visible.length
        ? `<div class="empty">${all.length ? 'Нет подходящих глав по выбранным фильтрам' : 'Глав пока нет — нажмите «Новая глава», чтобы начать работу'}</div>`
        : '')
    )
  }

  function renderFileRowHtml(f) {
    const archiveTag = f.is_archived ? ` · Архив${f.saved_bytes ? ` (−${fmtBytes(f.saved_bytes)})` : ''}` : ''
    const fileCommentsCount = state.comments.filter(cm => cm.file_id === f.id).length
    const ch = chapterById(f.chapter_id)
    const canDelete = isAdmin() || (f.uploaded_by === state.userId && ch && ch.stage < 4)

    return (
      `<div class="row file">` +
      `<div class="grow">${esc(f.file_name)}` +
      `<small style="display:block">${STEP_NAMES[f.stage_index]} · ${esc(memberName(f.uploaded_by))} · ${fmtDate(f.created_at)} · ${fmtBytes(f.size_bytes)} · ${fileCategory(f)}${archiveTag}</small>` +
      `</div>` +
      `<div class="fileActions">` +
      `<button type="button" class="bare" title="Комментировать файл" data-action="comment-file" data-chapter-id="${esc(f.chapter_id)}" data-file-id="${esc(f.id)}">${icon('chat')}${fileCommentsCount || ''}</button>` +
      (isAdmin()
        ? `<button type="button" class="bare" title="Настройки файла" data-action="edit-file" data-id="${esc(f.id)}">${icon('pen')}</button>`
        : '') +
      (canDelete
        ? `<button type="button" class="bare" title="Удалить файл" data-action="delete-file" data-id="${esc(f.id)}">${icon('trash')}</button>`
        : '') +
      `<button type="button" title="Скачать" data-action="download-file" data-id="${esc(f.id)}">${icon('download')}</button>` +
      `</div></div>`
    )
  }

  function renderStoragePage() {
    const chapters = titleChapters().filter(c => {
      if (state.filterArchive === '') return true
      return (c.stage === 4) === (state.filterArchive === '1')
    })

    const titleChapterIds = new Set(titleChapters().map(c => c.id))
    const totalSaved = state.files
      .filter(f => titleChapterIds.has(f.chapter_id))
      .reduce((sum, f) => sum + (Number(f.saved_bytes) || 0), 0)

    const kindLabels = ['Сканы', 'Текст', 'Архивы']
    let firstOpened = false

    const groupsHtml = chapters
      .map(c => {
        const ff = chapterFiles(c.id).filter(
          f => state.filterKind === '' || fileCategory(f) === kindLabels[Number(state.filterKind)]
        )
        if (!ff.length) return ''
        const openAttr = !firstOpened ? ((firstOpened = true), 'open') : ''
        return (
          `<details class="panel" ${openAttr}>` +
          `<summary>Глава ${c.number} · ${STAGES[c.stage]} (${ff.length})</summary>` +
          ff
            .slice()
            .sort((a, b) => a.stage_index - b.stage_index)
            .map(renderFileRowHtml)
            .join('') +
          `<button type="button" class="full" data-action="detail" data-id="${esc(c.id)}">Открыть главу и комментарии</button>` +
          `</details>`
        )
      })
      .join('')

    return (
      `<div class="toolbar"><h2>Файлы в облаке</h2>` +
      `<select aria-label="Все типы" data-change="filter-kind">` +
      `<option value="">Все типы</option>` +
      kindLabels.map((l, idx) => `<option value="${idx}" ${state.filterKind === String(idx) ? 'selected' : ''}>${l}</option>`).join('') +
      `</select>` +
      `<select aria-label="Все статусы" data-change="filter-archive">` +
      `<option value="">Все статусы</option>` +
      `<option value="0" ${state.filterArchive === '0' ? 'selected' : ''}>Актуальные</option>` +
      `<option value="1" ${state.filterArchive === '1' ? 'selected' : ''}>Архив</option>` +
      `</select></div>` +
      `<label>Тайтл<select data-change="switch-title">` +
      state.titles.map(t => `<option value="${esc(t.id)}" ${t.id === currentTitle()?.id ? 'selected' : ''}>${esc(t.name)}</option>`).join('') +
      `</select></label>` +
      `<p class="muted">Серверное сжатие gzip освободило ${fmtBytes(totalSaved)}</p>` +
      (groupsHtml || `<p class="empty">Файлов по выбранным фильтрам нет</p>`)
    )
  }

  function renderTeamPage() {
    const activeMembers = state.members
      .filter(m => m.is_active)
      .sort((a, b) => b.xp - a.xp)
    const filtered = activeMembers.filter(m => !state.filterRole || m.roles.includes(state.filterRole))

    const personCard = (m, rightHtml) =>
      `<div class="panel row person"><div><strong>${esc(m.display_name)}</strong>${m.roles.includes('admin') ? '<span class="badgeAdmin">Админ</span>' : ''}<small>${esc(memberRolesLabel(m))}</small></div>${rightHtml}</div>`

    return (
      `<div class="toolbar"><h2>Команда · ${filtered.length}</h2>` +
      (isAdmin()
        ? `<button type="button" class="primary" data-action="open-member-form">${icon('plus')}Участник</button>`
        : '') +
      `<select aria-label="Все роли" data-change="filter-role">` +
      `<option value="">Все роли</option>` +
      ROLE_KEYS.map(r => `<option value="${r}" ${state.filterRole === r ? 'selected' : ''}>${ROLE_LABELS[r]}</option>`).join('') +
      `</select></div>` +
      `<h3>Лидеры по XP</h3>` +
      `<div class="grid">` +
      filtered
        .slice(0, 3)
        .map((m, idx) => personCard(m, `<b class="xp">#${idx + 1} · ${m.xp} XP</b>`))
        .join('') +
      `</div>` +
      `<h3>Участники</h3>` +
      `<div class="grid">` +
      filtered
        .map(m =>
          personCard(
            m,
            `<span class="xp">${m.xp} XP</span>` +
              (isAdmin()
                ? `<button type="button" class="bare" aria-label="Редактировать" data-action="open-member-form" data-id="${esc(m.id)}">${icon('pen')}</button>`
                : '')
          )
        )
        .join('') +
      `</div>`
    )
  }

  function renderFeedHtml(limit) {
    const list = limit ? state.events.slice(0, limit) : state.events
    if (!list.length) return `<p class="empty">Событий пока нет</p>`
    return list
      .map(
        ev =>
          `<div class="panel row person"><div><b>${esc(memberName(ev.actor_id))}</b> · ${esc(ev.message)}<small>${fmtDateTime(ev.created_at)}</small></div>` +
          (isAdmin()
            ? `<button type="button" class="bare" aria-label="Изменить запись" data-action="edit-event" data-id="${esc(ev.id)}">${icon('pen')}</button>`
            : '') +
          `</div>`
      )
      .join('')
  }

  function renderActivityPage() {
    return `<div class="toolbar"><h2>Активность команды</h2></div>` + renderFeedHtml()
  }

  function render() {
    if (!currentUser()) {
      renderProfileChooser()
      return
    }
    const prevBoardScroll = $('.board')?.scrollLeft || 0
    const prevWinScroll = window.scrollY
    renderHeader()
    const pages = [renderBoardPage, renderStoragePage, renderTeamPage, renderActivityPage]
    main.innerHTML = pages[state.page]()
    if ($('.board')) $('.board').scrollLeft = prevBoardScroll
    window.scrollTo(0, prevWinScroll)
  }

  // ==========================================================================
  // Модальные представления: глава, комментарии, обложка, участники, фильтры
  // ==========================================================================

  function renderChapterFilesHtml(ch) {
    const ff = chapterFiles(ch.id).slice().sort((a, b) => a.stage_index - b.stage_index)
    if (!ff.length) return `<p class="muted">Файлы ещё не загружены.</p>`
    return ff.map(renderFileRowHtml).join('')
  }

  function renderCommentNodeHtml(cm, childrenMap, filesMap) {
    const author = memberById(cm.author_id)
    const canModify = isAdmin() || cm.author_id === state.userId
    const linkedFile = cm.file_id ? filesMap.get(cm.file_id) : null
    const children = childrenMap.get(cm.id) || []
    const isEditing = state.editingCommentId === cm.id

    const bodyArea = isEditing
      ? `<form data-form="edit-comment" data-id="${esc(cm.id)}">` +
        `<textarea name="body" required maxlength="2000">${esc(cm.body)}</textarea>` +
        `<div class="row" style="margin-top:8px">` +
        `<button type="submit" class="primary">Сохранить</button>` +
        `<button type="button" class="bare" data-action="cancel-edit-comment">Отмена</button>` +
        `</div></form>`
      : `<div class="commentBody">${escMultiline(cm.body)}</div>`

    return (
      `<div class="commentNode" data-comment-id="${esc(cm.id)}">` +
      `<div class="commentHead">` +
      `<span><span class="commentAuthor">${esc(author?.display_name || 'Участник')}</span>` +
      (author?.roles?.includes('admin') ? `<span class="badgeAdmin">Админ</span>` : '') +
      `</span>` +
      `<span class="muted">${fmtDateTime(cm.created_at)}${cm.is_edited ? ' · изменено' : ''}</span>` +
      `</div>` +
      (cm.file_id
        ? `<div class="fileBadge">${icon('clip')}${esc(linkedFile ? linkedFile.file_name : 'Удалённый файл')}</div>`
        : '') +
      bodyArea +
      (!isEditing
        ? `<div class="commentFoot">` +
          `<button type="button" class="bare" data-action="reply-comment" data-id="${esc(cm.id)}">Ответить</button>` +
          (canModify
            ? `<button type="button" class="bare" data-action="start-edit-comment" data-id="${esc(cm.id)}">Изменить</button>` +
              `<button type="button" class="bare" style="color:var(--danger)" data-action="delete-comment" data-id="${esc(cm.id)}">Удалить</button>`
            : '') +
          `</div>`
        : '') +
      (children.length
        ? `<div class="commentReplies">${children.map(child => renderCommentNodeHtml(child, childrenMap, filesMap)).join('')}</div>`
        : '') +
      `</div>`
    )
  }

  function renderCommentsListHtml(chapterId) {
    const all = chapterComments(chapterId)
    const chFiles = chapterFiles(chapterId)
    const filesMap = new Map(chFiles.map(f => [f.id, f]))

    const filtered = state.commentFileFilter
      ? all.filter(cm => cm.file_id === state.commentFileFilter || (cm.parent_id && all.find(p => p.id === cm.parent_id)?.file_id === state.commentFileFilter))
      : all

    const byId = new Set(filtered.map(c => c.id))
    const childrenMap = new Map()
    const roots = []
    for (const cm of filtered) {
      if (cm.parent_id && byId.has(cm.parent_id)) {
        if (!childrenMap.has(cm.parent_id)) childrenMap.set(cm.parent_id, [])
        childrenMap.get(cm.parent_id).push(cm)
      } else {
        roots.push(cm)
      }
    }

    const filesWithComments = chFiles.filter(f => all.some(cm => cm.file_id === f.id))
    const filterChips =
      filesWithComments.length > 0
        ? `<div class="commentFilterBar">` +
          `<button type="button" class="chip ${!state.commentFileFilter ? 'active' : ''}" data-action="filter-comments-file" data-file-id="">Все (${all.length})</button>` +
          filesWithComments
            .map(f => {
              const cnt = all.filter(cm => cm.file_id === f.id).length
              return `<button type="button" class="chip ${state.commentFileFilter === f.id ? 'active' : ''}" data-action="filter-comments-file" data-file-id="${esc(f.id)}">${esc(f.file_name)} (${cnt})</button>`
            })
            .join('') +
          `</div>`
        : ''

    if (!roots.length) {
      return filterChips + `<p class="muted">Комментариев пока нет — начните обсуждение главы или файла.</p>`
    }

    return filterChips + `<div class="commentTree">${roots.map(r => renderCommentNodeHtml(r, childrenMap, filesMap)).join('')}</div>`
  }

  function openChapterDetail(chapterId, preserveScroll = false) {
    const ch = chapterById(chapterId)
    if (!ch) return
    if (state.openChapterId !== chapterId) {
      state.commentReplyToId = null
      state.commentFileFilter = ''
      state.commentSelectedFileId = ''
      state.editingCommentId = null
    }
    state.openChapterId = chapterId

    const s = ch.stage
    const chFiles = chapterFiles(ch.id)
    const chComments = chapterComments(ch.id)
    const allowedSteps = [0, 1, 2, 3].map(
      j => (isAdmin() || (canWorkStep(ch, j) && j <= [0, 2, 3, 3, 3][s] && s !== 4))
    )
    const defaultUploadStep = isAdmin() ? Math.min(3, [0, 2, 3, 3, 3][s]) : allowedSteps.lastIndexOf(true)
    const canUploadAny = allowedSteps.some(Boolean)

    const checksHtml =
      s === 1
        ? [1, 2]
            .map(stepIdx => {
              const checked = stepIdx === 1 ? ch.clean_ready : ch.translation_ready
              const allowed = canWorkStep(ch, stepIdx)
              return (
                `<label class="row check">` +
                `<input type="checkbox" ${checked ? 'checked' : ''} ${allowed ? '' : 'disabled'} data-change="mark-ready" data-id="${esc(ch.id)}" data-step="${stepIdx}">` +
                `${STEP_NAMES[stepIdx]} готов</label>`
              )
            })
            .join('')
        : ''

    const replyTarget = state.commentReplyToId ? state.comments.find(c => c.id === state.commentReplyToId) : null

    const html =
      `<div class="row between"><span style="color:${STAGE_COLORS[s]}">${icon(STAGE_ICONS[s])} ${STAGES[s]}</span>` +
      `<span class="verBadge">Версия v${ch.version}</span></div>` +
      `<p class="muted">${s === 4 ? 'Выпущена' : 'Срок сдачи'} · ${fmtDate(ch.due_date)}</p>` +
      (ch.source_url
        ? `<p><a target="_blank" rel="noopener noreferrer" href="${esc(ch.source_url)}">Первоисточник</a></p>`
        : '') +
      STEP_NAMES.map(
        (stepLabel, idx) =>
          `<div class="row file"><span class="grow">${stepLabel}</span><span>${esc(memberName(ch[STEP_FIELDS[idx]]))}</span>${stepCompleted(ch, idx) ? icon('ok') : ''}</div>`
      ).join('') +
      checksHtml +
      `<h3>Файлы · ${chFiles.length}</h3>` +
      `<div id="chapterFilesBox">${renderChapterFilesHtml(ch)}</div>` +
      (s >= 3 && chFiles.some(f => f.stage_index === 3)
        ? `<button type="button" class="full" data-action="pack-zip" data-id="${esc(ch.id)}">${icon('download')}Скачать релиз bakamachi_${ch.number}.zip (CRC32)</button>`
        : '') +
      (canUploadAny
        ? `<div class="panel" style="margin-top:14px">` +
          `<label style="margin-top:0">Этап загрузки<select id="uploadStep">` +
          [0, 1, 2, 3]
            .map(idx =>
              allowedSteps[idx]
                ? `<option value="${idx}" ${idx === defaultUploadStep ? 'selected' : ''}>${STEP_NAMES[idx]}</option>`
                : ''
            )
            .join('') +
          `</select></label>` +
          `<input id="uploadInput" type="file" multiple accept=".png,.jpg,.jpeg,.webp,.txt,.zip" data-change="upload-files" data-id="${esc(ch.id)}">` +
          `<label class="row check"><input type="checkbox" id="encryptUpload">${icon('lock')}Клиентское шифрование вложений (AES-GCM 256)</label>` +
          `<p class="muted" style="margin:8px 0 0">PNG, JPG, WebP, TXT (только «Перевод») или ZIP · антидубль SHA-256 и pHash ≥ 88%</p>` +
          `</div>`
        : '') +
      (s !== 1 && s < 4 && canWorkStep(ch, STAGE_TASKS[s][0])
        ? `<button type="button" class="primary full" data-action="move-chapter" data-id="${esc(ch.id)}" data-stage="${s + 1}">${icon('ok')}${['Передать на клин и перевод', '', 'Передать на проверку', 'Опубликовать'][s]}</button>`
        : '') +
      (s === 3 && !chFiles.some(f => f.stage_index === 3)
        ? `<p class="warning">Для публикации релиза необходима загруженная вёрстка.</p>`
        : '') +
      // Секция комментариев (СТ-07)
      `<section class="commentsSection">` +
      `<h3>Комментарии · ${chComments.length}</h3>` +
      `<div id="commentTreeBox">${renderCommentsListHtml(ch.id)}</div>` +
      `<form data-form="add-comment" data-chapter-id="${esc(ch.id)}">` +
      (replyTarget
        ? `<div class="replyNotice"><span>Ответ для <b>${esc(memberName(replyTarget.author_id))}</b></span><button type="button" class="bare" data-action="cancel-reply">${icon('x')}</button></div>`
        : '') +
      (chFiles.length
        ? `<label>Привязка к файлу (необязательно)<select name="file_id">` +
          `<option value="">Без привязки к файлу</option>` +
          chFiles
            .map(
              f =>
                `<option value="${esc(f.id)}" ${state.commentSelectedFileId === f.id ? 'selected' : ''}>${esc(f.file_name)} (${STEP_NAMES[f.stage_index]})</option>`
            )
            .join('') +
          `</select></label>`
        : '') +
      `<label>Новый комментарий<textarea id="commentBody" name="body" required maxlength="2000" placeholder="Напишите комментарий к главе или файлу…"></textarea></label>` +
      `<button type="submit" class="primary full">${icon('chat')}Отправить комментарий</button>` +
      `</form></section>` +
      // Административные действия с главой
      (isAdmin() || (s === 0 && canWorkStep(ch, 0))
        ? `<div style="margin-top:20px;padding-top:14px;border-top:1px solid var(--line)">` +
          `<button type="button" class="full" data-action="open-chapter-form" data-id="${esc(ch.id)}">${icon('pen')}Настройки главы</button>` +
          (isAdmin() && s > 0
            ? `<button type="button" class="bare full" data-action="move-chapter" data-id="${esc(ch.id)}" data-stage="${s - 1}">Вернуть на этап «${STAGES[s - 1]}»</button>`
            : '') +
          (isAdmin()
            ? `<button type="button" class="danger full" data-action="ask-delete-chapter" data-id="${esc(ch.id)}">${icon('trash')}Удалить главу</button>`
            : '') +
          `</div>`
        : '')

    popup(`Глава ${ch.number}`, html, { wide: true, modalType: 'chapter', preserveScroll })
  }

  // Кастомная обложка главной страницы для администраторов с превью до сохранения (ПТ-05, СТ-06)
  function openCoverModal() {
    if (!isAdmin()) return tell('Управление обложкой доступно только администраторам')
    const title = currentTitle()
    if (!title) return
    revokeCoverPreview()

    const currentUrl = title.cover_url || '/cover.jpeg'
    const hasCustom = Boolean(title.cover_url)
    const updatedInfo =
      title.cover_updated_at && title.cover_updated_by
        ? `Обновлена: ${memberName(title.cover_updated_by)} · ${fmtDateTime(title.cover_updated_at)}`
        : 'Используется стандартная обложка платформы'

    popup(
      'Обложка главной страницы',
      `<p class="muted">Тайтл: <b>${esc(title.name)}</b></p>` +
        `<div id="coverPreviewBox" class="coverPreview" style="--preview-url:url(&quot;${esc(encodeURI(currentUrl))}&quot;)">` +
        `<span class="pill" style="align-self:flex-start;margin-bottom:10px">Предпросмотр</span>` +
        `<strong>${esc(title.name)}</strong>` +
        `</div>` +
        `<p id="coverMetaInfo" class="muted">${esc(updatedInfo)}</p>` +
        `<label>Выберите изображение (JPG, PNG или WebP, до 8 МБ)` +
        `<input id="coverFileInput" type="file" accept="image/jpeg,image/png,image/webp" data-change="preview-cover">` +
        `</label>` +
        `<button type="button" id="saveCoverBtn" class="primary full" disabled data-action="save-cover">Сохранить обложку</button>` +
        (hasCustom
          ? `<button type="button" class="danger full" data-action="reset-cover">Сбросить к стандартной обложке</button>`
          : ''),
      { modalType: 'cover' }
    )
  }

  async function handleCoverPreviewChange(input) {
    const file = input.files?.[0]
    revokeCoverPreview()
    const saveBtn = $('#saveCoverBtn', dlg)
    const previewBox = $('#coverPreviewBox', dlg)
    const metaInfo = $('#coverMetaInfo', dlg)
    if (!file) {
      if (saveBtn) saveBtn.disabled = true
      return
    }

    const ext = file.name.split('.').pop().toLowerCase()
    const allowedMimes = ['image/jpeg', 'image/png', 'image/webp']
    if (!allowedMimes.includes(file.type) || !['jpg', 'jpeg', 'png', 'webp'].includes(ext)) {
      input.value = ''
      return tell('Допустимы только изображения JPG, PNG или WebP')
    }
    if (!file.size || file.size > 8 * 1024 * 1024) {
      input.value = ''
      return tell('Размер обложки должен быть от 1 Б до 8 МБ')
    }

    const head = new Uint8Array(await file.slice(0, 16).arrayBuffer())
    const isJpg = head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff
    const isPng = head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47
    const isWebp = head[0] === 0x52 && head[1] === 0x49 && head[2] === 0x46 && head[3] === 0x46 && head[8] === 0x57 && head[9] === 0x45
    if (!isJpg && !isPng && !isWebp) {
      input.value = ''
      return tell('Файл повреждён или не является изображением JPG/PNG/WebP')
    }

    const objUrl = URL.createObjectURL(file)
    try {
      const img = new Image()
      img.src = objUrl
      await img.decode()
      state.pendingCoverFile = file
      state.pendingCoverPreviewUrl = objUrl
      if (previewBox) previewBox.style.setProperty('--preview-url', `url("${objUrl}")`)
      if (metaInfo) {
        metaInfo.textContent = `Предпросмотр до сохранения: ${file.name} · ${img.naturalWidth}×${img.naturalHeight} px · ${fmtBytes(file.size)}`
      }
      if (saveBtn) saveBtn.disabled = false
    } catch {
      URL.revokeObjectURL(objUrl)
      input.value = ''
      tell('Не удалось декодировать изображение для предпросмотра')
    }
  }

  async function saveCustomCover() {
    if (!isAdmin() || !state.pendingCoverFile) return
    const title = currentTitle()
    if (!title) return
    const file = state.pendingCoverFile
    const btn = $('#saveCoverBtn', dlg)
    if (btn) {
      btn.disabled = true
      btn.textContent = 'Загрузка в облако…'
    }
    try {
      const presigned = await api(`/api/titles/${title.id}/cover/presign`, {
        method: 'POST',
        json: { fileName: file.name, mimeType: file.type, sizeBytes: file.size }
      })
      const uploadRes = await fetch(presigned.uploadUrl, {
        method: presigned.method || 'PUT',
        headers: presigned.headers || { 'Content-Type': presigned.mimeType },
        body: await file.arrayBuffer()
      })
      if (!uploadRes.ok) throw new Error('Не удалось загрузить обложку в хранилище')

      const committed = await api(`/api/titles/${title.id}/cover`, {
        method: 'PUT',
        json: { storageKey: presigned.storageKey }
      })
      upsertById(state.titles, committed.title)
      if (committed.event) pushEvent(committed.event)
      revokeCoverPreview()
      dlg.close()
      render()
      tell('Обложка сохранена и обновлена у всех участников')
    } catch (e) {
      if (btn) {
        btn.disabled = false
        btn.textContent = 'Сохранить обложку'
      }
      tell(e.message)
    }
  }

  async function resetCustomCover() {
    if (!isAdmin()) return
    const title = currentTitle()
    if (!title) return
    try {
      const res = await api(`/api/titles/${title.id}/cover`, { method: 'DELETE' })
      upsertById(state.titles, res.title)
      if (res.event) pushEvent(res.event)
      dlg.close()
      render()
      tell('Установлена стандартная обложка')
    } catch (e) {
      tell(e.message)
    }
  }

  function openFiltersModal() {
    const activeMembers = state.members.filter(m => m.is_active)
    popup(
      'Фильтры доски',
      `<label>Исполнитель<select id="fWho"><option value="">Все участники</option>` +
        activeMembers
          .map(m => `<option value="${esc(m.id)}" ${state.filterWho === m.id ? 'selected' : ''}>${esc(m.display_name)}</option>`)
          .join('') +
        `</select></label>` +
        `<label>Этап<select id="fStage"><option value="">Все этапы</option>` +
        STAGES.map((s, idx) => `<option value="${idx}" ${state.filterStage === String(idx) ? 'selected' : ''}>${s}</option>`).join('') +
        `</select></label>` +
        `<button type="button" class="primary full" data-action="apply-filters">Применить</button>` +
        `<button type="button" class="bare full" data-action="clear-filters">Сбросить фильтры</button>`
    )
  }

  function openTitlesModal() {
    const title = currentTitle()
    popup(
      'Тайтлы и проекты',
      state.titles
        .map(
          t =>
            `<p style="margin:8px 0"><button type="button" class="${t.id === title?.id ? 'selected' : ''}" style="white-space:normal;text-align:left;width:100%" data-action="choose-title" data-id="${esc(t.id)}">${esc(t.name)}</button></p>`
        )
        .join('') +
        (isAdmin()
          ? `<form data-form="rename-title"><label>Название текущего тайтла<input name="name" required maxlength="160" value="${esc(title?.name || '')}"></label><button type="submit" class="primary full">Сохранить название</button></form>` +
            `<button type="button" class="full" data-action="open-cover">${icon('image')}Настроить обложку тайтла</button>` +
            `<form data-form="create-title"><label>Новый тайтл<input name="name" required maxlength="160" placeholder="Название нового проекта"></label><button type="submit" class="full">${icon('plus')}Создать тайтл</button></form>`
          : '')
    )
  }

  function openChapterFormModal(chapterId = null) {
    const ch = chapterId ? chapterById(chapterId) : null
    const nextNum = ch ? ch.number : Math.max(0, ...titleChapters().map(c => c.number)) + 1
    const activeMembers = state.members.filter(m => m.is_active)

    const roleSelects = STEP_ROLES.map((roleKey, idx) => {
      const candidates = activeMembers.filter(m => m.roles.includes(roleKey))
      const selectedId =
        ch?.[STEP_FIELDS[idx]] ||
        (idx === 0 && currentUser()?.roles.includes('scout') ? state.userId : candidates[0]?.id || '')
      return (
        `<label>${ROLE_LABELS[roleKey]}` +
        `<select name="${STEP_FIELDS[idx]}" ${isAdmin() ? '' : 'disabled'}>` +
        candidates
          .map(m => `<option value="${esc(m.id)}" ${m.id === selectedId ? 'selected' : ''}>${esc(m.display_name)}</option>`)
          .join('') +
        `</select></label>`
      )
    }).join('')

    popup(
      ch ? `Настройки главы ${ch.number}` : 'Новая глава',
      `<div class="muted">${esc(currentTitle()?.name || '')}${ch ? ` · версия v${ch.version}` : ''}</div>` +
        `<form data-form="save-chapter" data-id="${esc(ch?.id || '')}" data-version="${ch?.version ?? 1}">` +
        `<label>Номер главы<input required type="number" min="1" max="99999" name="number" value="${nextNum}"></label>` +
        `<label>${ch?.stage === 4 ? 'Дата публикации' : 'Срок сдачи'}<input required type="date" name="due_date" value="${esc(ch?.due_date || todayIso(7))}"></label>` +
        `<label>Ссылка на источник (необязательно)<input type="url" name="source_url" maxlength="512" placeholder="https://…" value="${esc(ch?.source_url || '')}"></label>` +
        (isAdmin()
          ? `<label>Этап<select name="stage">` +
            STAGES.map((s, idx) => `<option value="${idx}" ${(ch?.stage ?? 0) === idx ? 'selected' : ''}>${s}</option>`).join('') +
            `</select></label>`
          : '') +
        roleSelects +
        `<button type="submit" class="primary full">${ch ? 'Сохранить изменения' : 'Создать главу'}</button>` +
        `</form>`
    )
  }

  function openMemberFormModal(memberId = null) {
    if (!isAdmin()) return
    const m = memberId ? memberById(memberId) : null
    popup(
      m ? m.display_name : 'Новый участник',
      `<form data-form="save-member" data-id="${esc(m?.id || '')}">` +
        `<label>Имя профиля<input required maxlength="28" name="display_name" value="${esc(m?.display_name || '')}"></label>` +
        `<label>Опыт XP<input required type="number" min="0" name="xp" value="${m?.xp ?? 0}"></label>` +
        `<h3>Права и роли</h3>` +
        ROLE_KEYS.map(
          r =>
            `<label class="row check"><input type="checkbox" name="role" value="${r}" ${m?.roles?.includes(r) ? 'checked' : ''}>${ROLE_LABELS[r]}</label>`
        ).join('') +
        `<button type="submit" class="primary full">Сохранить</button>` +
        `</form>` +
        (m?.is_active
          ? `<button type="button" class="danger full" data-action="ask-deactivate-member" data-id="${esc(m.id)}">Удалить аккаунт</button>`
          : '')
    )
  }

  function openAskDeactivateMember(memberId) {
    if (!isAdmin()) return
    const target = memberById(memberId)
    if (!target || !target.is_active) return

    const otherActive = state.members.filter(m => m.is_active && m.id !== target.id)
    if (target.roles.includes('admin') && !otherActive.some(m => m.roles.includes('admin'))) {
      return tell('Сначала назначьте другого администратора')
    }

    const activeWork = state.chapters.filter(c => c.stage < 4 && STEP_FIELDS.some(f => c[f] === target.id))
    const exclusiveRoles = target.roles.filter(r => r !== 'admin' && !otherActive.some(m => m.roles.includes(r)))
    const workRoles = activeWork.flatMap(c => STEP_ROLES.filter((_, idx) => c[STEP_FIELDS[idx]] === target.id))
    const neededRoles = [...new Set([...exclusiveRoles, ...workRoles])]

    const fieldsHtml = neededRoles
      .map(roleKey => {
        let candidates = otherActive.filter(m => m.roles.includes(roleKey))
        const grant = !candidates.length
        if (grant) candidates = otherActive
        return (
          `<label>${ROLE_LABELS[roleKey]}${grant ? ' · передать роль' : ''}` +
          `<select data-reassign-role="${roleKey}">` +
          candidates.map(m => `<option value="${esc(m.id)}">${esc(m.display_name)}</option>`).join('') +
          `</select></label>`
        )
      })
      .join('')

    popup(
      `Удалить аккаунт «${target.display_name}»?`,
      `<p>Профиль будет деактивирован, а его XP обнулён. Загруженные файлы, события и комментарии сохранятся в истории команды.</p>` +
        (activeWork.length ? `<p>Переназначьте незавершённые главы (${activeWork.length}):</p>` : '') +
        fieldsHtml +
        (target.id === state.userId ? `<p class="warning">После удаления текущего профиля вы перейдёте к выбору другого аккаунта.</p>` : '') +
        `<button type="button" class="danger full" data-action="confirm-deactivate-member" data-id="${esc(target.id)}">Подтвердить удаление</button>` +
        `<button type="button" class="full" data-action="open-member-form" data-id="${esc(target.id)}">Отмена</button>`
    )
  }

  function openEditFileModal(fileId) {
    if (!isAdmin()) return
    const f = state.files.find(x => x.id === fileId)
    if (!f) return
    const baseName = f.file_name.slice(0, f.file_name.lastIndexOf('.'))
    const activeMembers = state.members.filter(m => m.is_active)

    popup(
      'Настройки файла',
      `<form data-form="save-file" data-id="${esc(f.id)}">` +
        `<label>Название (без расширения)<input name="baseName" required maxlength="100" value="${esc(baseName)}"></label>` +
        `<label>Глава<select name="chapter_id">` +
        titleChapters()
          .map(c => `<option value="${esc(c.id)}" ${c.id === f.chapter_id ? 'selected' : ''}>Глава ${c.number}</option>`)
          .join('') +
        `</select></label>` +
        `<label>Этап<select name="stage_index">` +
        [0, 1, 2, 3]
          .map(idx => `<option value="${idx}" ${idx === f.stage_index ? 'selected' : ''}>${STEP_NAMES[idx]}</option>`)
          .join('') +
        `</select></label>` +
        `<label>Автор<select name="uploaded_by">` +
        activeMembers
          .map(m => `<option value="${esc(m.id)}" ${m.id === f.uploaded_by ? 'selected' : ''}>${esc(m.display_name)}</option>`)
          .join('') +
        `</select></label>` +
        `<button type="submit" class="primary full">Сохранить</button>` +
        `</form>`
    )
  }

  function openNotifications() {
    state.unread = false
    render()
    popup(
      'Уведомления',
      renderFeedHtml(6) + `<button type="button" class="full" data-action="nav" data-page="3">${icon('pulse')}Вся активность</button>`,
      { modalType: 'notifications' }
    )
  }

  function openProfileModal() {
    const u = currentUser()
    if (!u) return
    const activeMembers = state.members.filter(m => m.is_active)
    popup(
      'Профиль участника',
      `<div class="panel row person"><div><strong>${esc(u.display_name)}</strong>${u.roles.includes('admin') ? '<span class="badgeAdmin">Админ</span>' : ''}<small>${esc(memberRolesLabel(u))}</small></div><b class="xp">${u.xp} XP</b></div>` +
        (isAdmin()
          ? `<p class="muted">Полный доступ администратора к тайтлам, обложке, главам, облачным файлам, комментариям и ролям команды.</p>` +
            `<button type="button" class="full" data-action="open-cover">${icon('image')}Обложка главной страницы</button>` +
            `<button type="button" class="full" data-action="open-member-form" data-id="${esc(u.id)}">${icon('pen')}Редактировать профиль</button>` +
            `<button type="button" class="full" data-action="nav" data-page="2">${icon('team')}Управление командой</button>` +
            `<button type="button" class="full" data-action="open-titles">${icon('settings')}Настройки тайтлов</button>`
          : '') +
        `<label>Сменить профиль<select data-change="switch-member">` +
        activeMembers
          .map(
            m =>
              `<option value="${esc(m.id)}" ${m.id === u.id ? 'selected' : ''}>${esc(m.display_name)}${m.roles.includes('admin') ? ' · Администратор' : ''}</option>`
          )
          .join('') +
        `</select></label>` +
        `<button type="button" class="full" data-action="logout">Выйти из сессии</button>`
    )
  }

  // ==========================================================================
  // Действия с облачным API (с обработкой конфликтов версий 409 · СТ-16)
  // ==========================================================================

  function handleVersionConflict(err) {
    if (err?.status === 409 && err?.payload?.code === 'VERSION_CONFLICT' && err.payload.chapter) {
      upsertById(state.chapters, err.payload.chapter)
      render()
      if (dlg.open && state.openChapterId === err.payload.chapter.id) {
        openChapterDetail(err.payload.chapter.id, true)
      }
      tell(`Конфликт изменений: карточка обновлена другим участником до v${err.payload.chapter.version}. Данные синхронизированы.`)
      return true
    }
    return false
  }

  async function selectMember(memberId) {
    try {
      const res = await api('/api/session/member', { method: 'POST', json: { member_id: memberId } })
      if (res.token) sessionToken = res.token
      state.userId = res.member?.id || null
      state.filterWho = ''
      state.filterStage = ''
      state.filterRole = ''
      dlg.close()
      render()
      connectRealtime()
    } catch (e) {
      tell(e.message)
    }
  }

  function logoutLocal() {
    if (sse) {
      try { sse.close() } catch {}
      sse = null
    }
    sessionToken = null
    state.userId = null
    try {
      sessionStorage.clear()
      localStorage.removeItem('bakamachi-v1')
    } catch {}
    document.body.replaceChildren()
    location.replace('/')
  }

  async function logout() {
    try {
      await fetch('/api/logout', { method: 'POST', headers: sessionToken ? { 'X-Session-Token': sessionToken } : {} })
    } catch {}
    logoutLocal()
  }

  async function markReady(chapterId, stepIdx, ready, checkboxEl) {
    const ch = chapterById(chapterId)
    if (!ch) return
    try {
      const res = await api(`/api/chapters/${ch.id}`, {
        method: 'PATCH',
        json: { action: 'mark', step: stepIdx, ready, version: ch.version }
      })
      upsertById(state.chapters, res.chapter)
      if (res.member) upsertById(state.members, res.member)
      if (Array.isArray(res.events)) res.events.forEach(pushEvent)
      render()
      if (dlg.open && state.openChapterId === ch.id) openChapterDetail(ch.id, true)
      tell(res.message)
    } catch (e) {
      if (checkboxEl) checkboxEl.checked = !ready
      if (!handleVersionConflict(e)) tell(e.message)
    }
  }

  async function moveChapter(chapterId, targetStage) {
    const ch = chapterById(chapterId)
    if (!ch || targetStage === ch.stage) return
    if (targetStage < 0 || targetStage > 4) return

    if (targetStage === 4) {
      if (!chapterFiles(ch.id).some(f => f.stage_index === 3)) {
        return tell('Сначала загрузите готовую вёрстку (этап «Тайпсет»)')
      }
      if (!confirm(`Опубликовать главу ${ch.number} и запустить серверную архивацию рабочих файлов?`)) return
    }

    try {
      const res = await api(`/api/chapters/${ch.id}`, {
        method: 'PATCH',
        json: { action: 'move', stage: targetStage, version: ch.version }
      })
      upsertById(state.chapters, res.chapter)
      if (res.member) upsertById(state.members, res.member)
      if (Array.isArray(res.files)) res.files.forEach(f => upsertById(state.files, f))
      if (Array.isArray(res.events)) res.events.forEach(pushEvent)
      dlg.close()
      render()
      tell(res.message)
    } catch (e) {
      if (!handleVersionConflict(e)) tell(e.message)
    }
  }

  // ==========================================================================
  // Загрузка и скачивание файлов по Presigned URL + сборка ZIP CRC32
  // ==========================================================================

  async function buildSeedDemoBlob(file) {
    const ch = chapterById(file.chapter_id)
    const n = ch?.number || 1
    if (file.stage_index === 2 || file.file_name.endsWith('.txt')) {
      return new Blob(
        [`Глава ${n} · Перевод\n\n— Лифт снова остановился на тринадцатом этаже.\n— Но в нашем здании всего двенадцать.`],
        { type: 'text/plain;charset=utf-8' }
      )
    }
    const im = new Image()
    im.src = currentTitle()?.cover_url || '/cover.jpeg'
    await im.decode()
    const canvas = document.createElement('canvas')
    canvas.width = 900
    canvas.height = 600
    const ctx = canvas.getContext('2d')
    ctx.fillStyle = '#171323'
    ctx.fillRect(0, 0, 900, 600)
    ctx.drawImage(im, 0, im.height * 0.07, im.width, im.width / 3, 0, 130, 900, 300)
    ctx.fillStyle = '#ffffff'
    ctx.font = '26px system-ui, Arial'
    ctx.fillText(`bakamachi   /   Глава ${n}   /   ${STEP_NAMES[file.stage_index]}`, 36, 78)
    if (file.stage_index === 3) {
      ctx.fillText('Лифт снова остановился на тринадцатом этаже.', 36, 510)
    }
    return new Promise(resolve => canvas.toBlob(resolve, 'image/png'))
  }

  async function fetchFileBlob(file) {
    if (file.storage_key.startsWith('seed/') && !file.file_name.endsWith('.txt')) {
      try {
        return await buildSeedDemoBlob(file)
      } catch {}
    }
    const { downloadUrl } = await api(`/api/files/${file.id}/presign`)
    const res = await fetch(downloadUrl)
    if (!res.ok) throw new Error('Не удалось скачать файл из облачного хранилища')
    let u8 = new Uint8Array(await res.arrayBuffer())
    if (isEncryptedBytes(u8)) {
      const pass = prompt(`Файл «${file.file_name}» зашифрован (AES-GCM). Введите ключ расшифровки:`)
      if (!pass) throw new Error('Расшифровка отменена')
      try {
        u8 = await decryptBytesAesGcm(u8, pass)
      } catch {
        throw new Error('Неверный ключ расшифровки AES-GCM')
      }
    }
    return new Blob([u8], { type: file.mime_type })
  }

  async function downloadCloudFile(fileId) {
    const file = state.files.find(f => f.id === fileId)
    if (!file) return
    try {
      const blob = await fetchFileBlob(file)
      const link = document.createElement('a')
      link.href = URL.createObjectURL(blob)
      link.download = file.file_name
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 30000)
    } catch (e) {
      tell(e.message)
    }
  }

  async function uploadChapterFiles(chapterId, fileList, stageIndex, encryptFlag) {
    const input = $('#uploadInput', dlg)
    if (input) input.disabled = true
    let encPass = null
    if (encryptFlag) {
      encPass = prompt('Задайте пароль клиентского шифрования AES-GCM для загружаемых файлов:')
      if (!encPass) {
        if (input) {
          input.disabled = false
          input.value = ''
        }
        return tell('Загрузка отменена: не указан ключ шифрования')
      }
    }

    let added = 0
    const errors = []
    const mimeMap = {
      jpg: 'image/jpeg',
      jpeg: 'image/jpeg',
      png: 'image/png',
      webp: 'image/webp',
      txt: 'text/plain',
      zip: 'application/zip'
    }

    for (const file of Array.from(fileList)) {
      try {
        if (!file.name.includes('.') || !file.size) throw new Error('Проверьте ненулевой размер и расширение файла')
        const ext = file.name.split('.').pop().toLowerCase()
        const expectedMime = mimeMap[ext]
        const validMime =
          expectedMime &&
          (file.type === expectedMime ||
            (ext === 'zip' && file.type === 'application/x-zip-compressed') ||
            (ext === 'txt' && (!file.type || file.type.startsWith('text/plain'))))
        if (!validMime || (ext === 'txt' && stageIndex !== 2)) {
          throw new Error('Недопустимый тип файла для выбранного этапа')
        }

        const rawBuf = await file.arrayBuffer()
        if (ext === 'zip' && new DataView(rawBuf).getUint32(0, false) !== 0x504b0304) {
          throw new Error('Неверная сигнатура ZIP (0x504b0304)')
        }

        const { sha256, phash } = await hashFileOffThread(file, rawBuf)
        const uploadBytes = encPass ? await encryptBytesAesGcm(rawBuf, encPass) : new Uint8Array(rawBuf)

        let presigned
        try {
          presigned = await api('/api/files/presign', {
            method: 'POST',
            json: {
              chapterId,
              stageIndex,
              fileName: file.name,
              mimeType: expectedMime,
              sizeBytes: uploadBytes.byteLength,
              sha256,
              phash
            }
          })
        } catch (err) {
          if (err?.status === 409 && err?.payload?.code === 'SIMILAR_PHASH') {
            if (!confirm(`${err.payload.error}. Всё равно загрузить?`)) continue
            presigned = await api('/api/files/presign', {
              method: 'POST',
              json: {
                chapterId,
                stageIndex,
                fileName: file.name,
                mimeType: expectedMime,
                sizeBytes: uploadBytes.byteLength,
                sha256,
                phash,
                forceSimilar: true
              }
            })
          } else {
            throw err
          }
        }

        const putRes = await fetch(presigned.uploadUrl, {
          method: presigned.method || 'PUT',
          headers: presigned.headers || { 'Content-Type': expectedMime },
          body: uploadBytes
        })
        if (!putRes.ok) throw new Error('Ошибка загрузки объекта по подписанному URL')

        const committed = await api('/api/files/commit', {
          method: 'POST',
          json: {
            chapterId,
            stageIndex,
            fileName: file.name,
            mimeType: expectedMime,
            sizeBytes: uploadBytes.byteLength,
            storageKey: presigned.storageKey,
            sha256,
            phash
          }
        })
        upsertById(state.files, committed.file)
        if (committed.event) pushEvent(committed.event)
        added++
      } catch (e) {
        errors.push(`${file.name} · ${e.message}`)
      }
    }

    render()
    if (dlg.open && state.openChapterId === chapterId) openChapterDetail(chapterId, true)
    tell(errors.join(' / ') || `Загружено в облако файлов: ${added}`)
  }

  // Сборка релизного архива bakamachi_<N>.zip с расчётом CRC32 (СТ-13)
  async function packReleaseZip(chapterId) {
    const ch = chapterById(chapterId)
    if (!ch) return
    try {
      const typesetFiles = chapterFiles(ch.id).filter(f => f.stage_index === 3)
      if (!typesetFiles.length) return tell('Нет файлов вёрстки для сборки релиза')

      const blocks = []
      const directory = []
      let offset = 0
      let count = 0

      for (const f of typesetFiles) {
        const blob = await fetchFileBlob(f)
        const data = new Uint8Array(await blob.arrayBuffer())
        const entryName = new TextEncoder().encode(`${++count}_${f.file_name.replace(/[\\/]/g, '_')}`)
        let crc = -1
        for (const byte of data) {
          crc ^= byte
          for (let bit = 0; bit < 8; bit++) {
            crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0)
          }
        }

        const localHeader = new Uint8Array(30)
        let dv = new DataView(localHeader.buffer)
        dv.setUint32(0, 0x04034b50, true)
        dv.setUint16(4, 20, true)
        dv.setUint16(6, 2048, true)
        dv.setUint16(12, 33, true)
        dv.setUint32(14, ~crc >>> 0, true)
        dv.setUint32(18, data.length, true)
        dv.setUint32(22, data.length, true)
        dv.setUint16(26, entryName.length, true)

        const centralHeader = new Uint8Array(46)
        dv = new DataView(centralHeader.buffer)
        dv.setUint32(0, 0x02014b50, true)
        dv.setUint16(4, 20, true)
        centralHeader.set(localHeader.subarray(4), 6)
        dv.setUint32(42, offset, true)

        directory.push(centralHeader, entryName)
        blocks.push(localHeader, entryName, data)
        offset += 30 + entryName.length + data.length
      }

      const end = new DataView(new ArrayBuffer(22))
      end.setUint32(0, 0x06054b50, true)
      end.setUint16(8, count, true)
      end.setUint16(10, count, true)
      end.setUint32(12, directory.reduce((s, x) => s + x.length, 0), true)
      end.setUint32(16, offset, true)

      const zipBlob = new Blob([...blocks, ...directory, end], { type: 'application/zip' })
      const link = document.createElement('a')
      link.download = `bakamachi_${ch.number}.zip`
      link.href = URL.createObjectURL(zipBlob)
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 30000)
      tell(`Собран архив bakamachi_${ch.number}.zip`)
    } catch (e) {
      tell(e.message || 'Не удалось собрать релизный ZIP')
    }
  }

  // ==========================================================================
  // Единое делегирование событий (клики, формы, input/change, Drag&Drop, клавиши)
  // ==========================================================================

  document.addEventListener('click', async e => {
    if (e.target.closest('[data-stop-click]')) {
      e.stopPropagation()
      return
    }
    const actionEl = e.target.closest('[data-action]')
    if (actionEl) {
      const act = actionEl.dataset.action
      const id = actionEl.dataset.id

      switch (act) {
        case 'close-dialog':
          dlg.close()
          return
        case 'select-member':
          await selectMember(id)
          return
        case 'logout':
          await logout()
          return
        case 'nav':
          state.page = Number(actionEl.dataset.page)
          if (state.page === 3) state.unread = false
          dlg.close()
          render()
          return
        case 'open-notifications':
          openNotifications()
          return
        case 'open-profile':
          openProfileModal()
          return
        case 'open-cover':
          openCoverModal()
          return
        case 'save-cover':
          await saveCustomCover()
          return
        case 'reset-cover':
          await resetCustomCover()
          return
        case 'open-titles':
          openTitlesModal()
          return
        case 'choose-title':
          state.titleId = id
          state.filterWho = ''
          state.filterStage = ''
          dlg.close()
          render()
          return
        case 'view-mode':
          state.listMode = actionEl.dataset.list === '1'
          render()
          return
        case 'toggle-published':
          state.showAllPublished = !state.showAllPublished
          render()
          return
        case 'open-filters':
          openFiltersModal()
          return
        case 'apply-filters':
          state.filterWho = $('#fWho', dlg)?.value || ''
          state.filterStage = $('#fStage', dlg)?.value ?? ''
          dlg.close()
          render()
          return
        case 'clear-filters':
          state.filterWho = ''
          state.filterStage = ''
          state.filterQuery = ''
          dlg.close()
          render()
          return
        case 'open-chapter-form':
          openChapterFormModal(id || null)
          return
        case 'detail':
          openChapterDetail(id)
          return
        case 'move-chapter':
          await moveChapter(id, Number(actionEl.dataset.stage))
          return
        case 'ask-delete-chapter': {
          const ch = chapterById(id)
          if (!ch || !isAdmin()) return
          const fLen = chapterFiles(ch.id).length
          const cLen = chapterComments(ch.id).length
          popup(
            `Удалить главу ${ch.number}?`,
            `<p>Глава, её облачные файлы (${fLen}) и комментарии (${cLen}) будут каскадно удалены без возможности восстановления.</p>` +
              `<button type="button" class="danger full" data-action="confirm-delete-chapter" data-id="${esc(ch.id)}">Удалить навсегда</button>` +
              `<button type="button" class="full" data-action="detail" data-id="${esc(ch.id)}">Отмена</button>`
          )
          return
        }
        case 'confirm-delete-chapter':
          try {
            const ch = chapterById(id)
            const res = await api(`/api/chapters/${id}`, { method: 'DELETE' })
            state.chapters = state.chapters.filter(c => c.id !== id)
            state.files = state.files.filter(f => f.chapter_id !== id)
            state.comments = state.comments.filter(cm => cm.chapter_id !== id)
            if (res.event) pushEvent(res.event)
            dlg.close()
            render()
            tell(`Глава ${ch?.number || ''} удалена`)
          } catch (err) {
            tell(err.message)
          }
          return
        case 'download-file':
          await downloadCloudFile(id)
          return
        case 'edit-file':
          openEditFileModal(id)
          return
        case 'delete-file':
          if (!confirm('Удалить выбранный файл из облачного хранилища?')) return
          try {
            const res = await api(`/api/files/${id}`, { method: 'DELETE' })
            state.files = state.files.filter(f => f.id !== id)
            if (res.event) pushEvent(res.event)
            render()
            if (dlg.open && state.openChapterId) openChapterDetail(state.openChapterId, true)
            tell('Файл удалён')
          } catch (err) {
            tell(err.message)
          }
          return
        case 'pack-zip':
          await packReleaseZip(id)
          return
        case 'comment-file': {
          const cid = actionEl.dataset.chapterId
          const fid = actionEl.dataset.fileId
          state.commentSelectedFileId = fid
          openChapterDetail(cid, dlg.open && state.openChapterId === cid)
          setTimeout(() => $('#commentBody', dlg)?.focus(), 20)
          return
        }
        case 'filter-comments-file':
          state.commentFileFilter = actionEl.dataset.fileId || ''
          if (state.openChapterId) openChapterDetail(state.openChapterId, true)
          return
        case 'reply-comment':
          state.commentReplyToId = id
          if (state.openChapterId) openChapterDetail(state.openChapterId, true)
          setTimeout(() => $('#commentBody', dlg)?.focus(), 20)
          return
        case 'cancel-reply':
          state.commentReplyToId = null
          if (state.openChapterId) openChapterDetail(state.openChapterId, true)
          return
        case 'start-edit-comment':
          state.editingCommentId = id
          if (state.openChapterId) openChapterDetail(state.openChapterId, true)
          return
        case 'cancel-edit-comment':
          state.editingCommentId = null
          if (state.openChapterId) openChapterDetail(state.openChapterId, true)
          return
        case 'delete-comment':
          if (!confirm('Удалить комментарий и ветку ответов?')) return
          try {
            const res = await api(`/api/comments/${id}`, { method: 'DELETE' })
            const rm = new Set(res.removedIds || [id])
            state.comments = state.comments.filter(cm => !rm.has(cm.id))
            render()
            if (dlg.open && state.openChapterId) openChapterDetail(state.openChapterId, true)
            tell('Комментарий удалён')
          } catch (err) {
            tell(err.message)
          }
          return
        case 'open-member-form':
          openMemberFormModal(id || null)
          return
        case 'ask-deactivate-member':
          openAskDeactivateMember(id)
          return
        case 'confirm-deactivate-member': {
          const reassignments = {}
          for (const sel of $$('[data-reassign-role]', dlg)) {
            reassignments[sel.dataset.reassignRole] = sel.value
          }
          try {
            const deletingSelf = id === state.userId
            const res = await api(`/api/members/${id}/deactivate`, {
              method: 'POST',
              json: { reassignments }
            })
            state.members = res.members
            if (Array.isArray(res.changedChapters)) res.changedChapters.forEach(c => upsertById(state.chapters, c))
            if (res.event) pushEvent(res.event)
            dlg.close()
            if (deletingSelf) {
              await selectMember(null)
            } else {
              state.page = 2
              render()
            }
            tell('Аккаунт участника удалён')
          } catch (err) {
            tell(err.message)
          }
          return
        }
        case 'edit-event': {
          const ev = state.events.find(x => x.id === id)
          if (!ev || !isAdmin()) return
          const nextMsg = prompt('Текст события:', ev.message)?.trim()
          if (!nextMsg) return
          try {
            const res = await api(`/api/events/${id}`, { method: 'PATCH', json: { message: nextMsg } })
            pushEvent(res.event)
            render()
            if (dlg.open && state.openModalType === 'notifications') openNotifications()
          } catch (err) {
            tell(err.message)
          }
          return
        }
      }
    }

    const cardEl = e.target.closest('.card[data-card-id]')
    if (cardEl && !e.target.closest('button,input,label,a,select')) {
      openChapterDetail(cardEl.dataset.cardId)
    }
  })

  document.addEventListener('change', async e => {
    const t = e.target
    const kind = t.dataset.change
    if (!kind) return

    switch (kind) {
      case 'mark-ready':
        await markReady(t.dataset.id, Number(t.dataset.step), t.checked, t)
        return
      case 'preview-cover':
        await handleCoverPreviewChange(t)
        return
      case 'upload-files':
        if (t.files?.length) {
          const step = Number($('#uploadStep', dlg)?.value || 0)
          const encFlag = Boolean($('#encryptUpload', dlg)?.checked)
          await uploadChapterFiles(t.dataset.id, t.files, step, encFlag)
        }
        return
      case 'filter-kind':
        state.filterKind = t.value
        render()
        return
      case 'filter-archive':
        state.filterArchive = t.value
        render()
        return
      case 'switch-title':
        state.titleId = t.value
        render()
        return
      case 'filter-role':
        state.filterRole = t.value
        render()
        return
      case 'switch-member':
        await selectMember(t.value)
        return
    }
  })

  document.addEventListener('input', e => {
    if (e.target.dataset.input === 'search-chapter') {
      state.filterQuery = e.target.value
      const pos = e.target.selectionStart
      render()
      const box = $('[data-input="search-chapter"]')
      if (box) {
        box.focus()
        try { box.setSelectionRange(pos, pos) } catch {}
      }
    }
  })

  document.addEventListener('submit', async e => {
    const form = e.target
    const formKind = form.dataset.form
    if (!formKind) return
    e.preventDefault()

    try {
      if (formKind === 'rename-title') {
        const title = currentTitle()
        const name = form.elements.name.value.trim()
        const res = await api(`/api/titles/${title.id}`, { method: 'PATCH', json: { name } })
        upsertById(state.titles, res.title)
        if (res.event) pushEvent(res.event)
        dlg.close()
        render()
        tell('Название тайтла обновлено')
      } else if (formKind === 'create-title') {
        const name = form.elements.name.value.trim()
        const res = await api('/api/titles', { method: 'POST', json: { name } })
        upsertById(state.titles, res.title)
        state.titleId = res.title.id
        if (res.event) pushEvent(res.event)
        dlg.close()
        render()
        tell('Создан новый тайтл')
      } else if (formKind === 'save-chapter') {
        const chapterId = form.dataset.id
        const payload = {
          title_id: currentTitle()?.id,
          number: Number(form.elements.number.value),
          due_date: form.elements.due_date.value,
          source_url: form.elements.source_url.value.trim()
        }
        if (isAdmin()) {
          if (form.elements.stage) payload.stage = Number(form.elements.stage.value)
          for (const f of STEP_FIELDS) {
            if (form.elements[f]) payload[f] = form.elements[f].value
          }
        }
        if (chapterId) {
          payload.action = 'edit'
          payload.version = Number(form.dataset.version)
          const res = await api(`/api/chapters/${chapterId}`, { method: 'PATCH', json: payload })
          upsertById(state.chapters, res.chapter)
          if (Array.isArray(res.files)) res.files.forEach(f => upsertById(state.files, f))
          if (res.event) pushEvent(res.event)
        } else {
          const res = await api('/api/chapters', { method: 'POST', json: payload })
          upsertById(state.chapters, res.chapter)
          if (res.event) pushEvent(res.event)
        }
        dlg.close()
        render()
        tell(`Глава ${payload.number} сохранена`)
      } else if (formKind === 'save-member') {
        const memberId = form.dataset.id
        const roles = $$('input[name="role"]:checked', form).map(el => el.value)
        const payload = {
          display_name: form.elements.display_name.value.trim(),
          xp: Number(form.elements.xp.value),
          roles
        }
        if (memberId) {
          const res = await api(`/api/members/${memberId}`, { method: 'PATCH', json: payload })
          upsertById(state.members, res.member)
          if (Array.isArray(res.changedChapters)) res.changedChapters.forEach(c => upsertById(state.chapters, c))
          if (res.event) pushEvent(res.event)
        } else {
          const res = await api('/api/members', { method: 'POST', json: payload })
          upsertById(state.members, res.member)
          if (res.event) pushEvent(res.event)
        }
        dlg.close()
        state.page = 2
        render()
        tell('Данные участника сохранены')
      } else if (formKind === 'save-file') {
        const fileId = form.dataset.id
        const res = await api(`/api/files/${fileId}`, {
          method: 'PATCH',
          json: {
            baseName: form.elements.baseName.value.trim(),
            chapter_id: form.elements.chapter_id.value,
            stage_index: Number(form.elements.stage_index.value),
            uploaded_by: form.elements.uploaded_by.value
          }
        })
        upsertById(state.files, res.file)
        if (res.event) pushEvent(res.event)
        render()
        openChapterDetail(res.file.chapter_id)
        tell('Настройки файла обновлены')
      } else if (formKind === 'add-comment') {
        const chapterId = form.dataset.chapterId
        const body = form.elements.body.value.trim()
        const file_id = form.elements.file_id?.value || null
        const res = await api(`/api/chapters/${chapterId}/comments`, {
          method: 'POST',
          json: {
            body,
            file_id,
            parent_id: state.commentReplyToId || null
          }
        })
        upsertById(state.comments, res.comment)
        if (res.event) pushEvent(res.event)
        state.commentReplyToId = null
        state.commentSelectedFileId = ''
        render()
        openChapterDetail(chapterId, true)
        tell('Комментарий добавлен')
      } else if (formKind === 'edit-comment') {
        const commentId = form.dataset.id
        const body = form.elements.body.value.trim()
        const res = await api(`/api/comments/${commentId}`, {
          method: 'PATCH',
          json: { body }
        })
        upsertById(state.comments, res.comment)
        state.editingCommentId = null
        if (state.openChapterId) openChapterDetail(state.openChapterId, true)
        tell('Комментарий обновлён')
      }
    } catch (err) {
      if (!handleVersionConflict(err)) tell(err.message)
    }
  })

  // Drag-and-Drop перенос карточек между колонками (СТ-02)
  document.addEventListener('dragstart', e => {
    const cardEl = e.target.closest('.card[data-card-id]')
    if (!cardEl || cardEl.getAttribute('draggable') !== 'true') return
    state.dragCardId = cardEl.dataset.cardId
    e.dataTransfer?.setData('text/plain', state.dragCardId)
  })

  document.addEventListener('dragend', () => {
    state.dragCardId = null
    $$('.lane.over').forEach(el => el.classList.remove('over'))
  })

  document.addEventListener('dragover', e => {
    const lane = e.target.closest('.lane[data-lane]')
    if (!lane || !state.dragCardId) return
    e.preventDefault()
    lane.classList.add('over')
  })

  document.addEventListener('dragleave', e => {
    const lane = e.target.closest('.lane[data-lane]')
    if (lane && !lane.contains(e.relatedTarget)) lane.classList.remove('over')
  })

  document.addEventListener('drop', async e => {
    const lane = e.target.closest('.lane[data-lane]')
    if (!lane || !state.dragCardId) return
    e.preventDefault()
    lane.classList.remove('over')
    const cardId = state.dragCardId
    state.dragCardId = null
    await moveChapter(cardId, Number(lane.dataset.lane))
  })

  // Клавиатурная навигация по карточкам и перенос этапов по Alt + Стрелки (СТ-02)
  document.addEventListener('keydown', async e => {
    const cardEl = e.target.closest?.('.card[data-card-id]')
    if (!cardEl || e.target !== cardEl) return
    const cardId = cardEl.dataset.cardId
    const stage = Number(cardEl.dataset.stage)

    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      openChapterDetail(cardId)
      return
    }

    if (e.altKey && (e.key === 'ArrowRight' || e.key === 'ArrowLeft')) {
      e.preventDefault()
      const delta = e.key === 'ArrowRight' ? 1 : -1
      await moveChapter(cardId, stage + delta)
      return
    }

    if (['ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight'].includes(e.key)) {
      const container = cardEl.parentElement
      const cardsInGroup = $$('.card[data-card-id]', container)
      const idx = cardsInGroup.indexOf(cardEl)
      if (e.key === 'ArrowDown' && idx < cardsInGroup.length - 1) {
        e.preventDefault()
        cardsInGroup[idx + 1].focus()
      } else if (e.key === 'ArrowUp' && idx > 0) {
        e.preventDefault()
        cardsInGroup[idx - 1].focus()
      } else if ((e.key === 'ArrowRight' || e.key === 'ArrowLeft') && !state.listMode) {
        const lanes = $$('.lane[data-lane]')
        const curLaneIdx = lanes.indexOf(cardEl.closest('.lane'))
        const nextLane = lanes[curLaneIdx + (e.key === 'ArrowRight' ? 1 : -1)]
        const targetCard = nextLane && $$('.card[data-card-id]', nextLane)[Math.max(0, idx)] || (nextLane && $('.card[data-card-id]', nextLane))
        if (targetCard) {
          e.preventDefault()
          targetCard.focus()
        }
      }
    }
  })

  // Инициализация приложения после входа
  syncBootstrap().catch(err => tell(err.message))
})()
