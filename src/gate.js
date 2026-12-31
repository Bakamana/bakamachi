window.addEventListener('pageshow', e => {
  if (e.persisted) location.reload()
})

const unlockForm = document.getElementById('unlock')
if (unlockForm) {
  unlockForm.addEventListener('submit', async e => {
    e.preventDefault()
    const field = unlockForm.elements.password
    const button = unlockForm.querySelector('button')
    const error = document.getElementById('error')
    error.textContent = ''
    button.disabled = true
    button.textContent = 'Проверяем…'
    try {
      const r = await fetch('/unlock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: field.value }),
        cache: 'no-store'
      })
      if (r.status === 429) {
        const retry = r.headers.get('retry-after') || '30'
        const payload = await r.json().catch(() => null)
        error.textContent = payload?.error || `Слишком много попыток входа. Подождите ${retry} сек.`
        return
      }
      if (r.status === 401) {
        field.select()
        error.textContent = 'Неверный пароль. Попробуйте ещё раз.'
        return
      }
      if (!r.ok || !r.headers.get('content-type')?.includes('javascript')) {
        throw new Error('unlock_failed')
      }
      const sessionToken = r.headers.get('x-session-token')
      if (sessionToken) {
        window.__BAKAMACHI_SESSION = sessionToken
      }
      field.value = ''
      const blobUrl = URL.createObjectURL(await r.blob())
      const script = document.createElement('script')
      script.src = blobUrl
      script.onload = () => URL.revokeObjectURL(blobUrl)
      script.onerror = () => {
        URL.revokeObjectURL(blobUrl)
        error.textContent = 'Ошибка загрузки приложения. Обновите страницу.'
      }
      document.body.append(script)
    } catch {
      error.textContent = 'Не удалось войти. Проверьте подключение и повторите попытку.'
    } finally {
      button.disabled = false
      button.textContent = 'Продолжить'
    }
  })
}
