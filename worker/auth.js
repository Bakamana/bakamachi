// ============================================================================
// worker/auth.js · Аутентификация PBKDF2, защита от брутфорса, сессии и RBAC
// ============================================================================

export const ROLE_KEYS = ['admin', 'scout', 'cleaner', 'translator', 'typesetter', 'publisher']
export const STEP_ROLES = ['scout', 'cleaner', 'translator', 'typesetter', 'publisher']
export const STAGE_POINTS = [20, 40, 50, 45, 25]

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export function b64ToBytes(b64) {
  const std = b64.replace(/-/g, '+').replace(/_/g, '/')
  const padded = std + '='.repeat((4 - (std.length % 4)) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function bytesToB64Url(bytes) {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function strToB64Url(str) {
  return bytesToB64Url(encoder.encode(str))
}

export function b64UrlToStr(b64url) {
  return decoder.decode(b64ToBytes(b64url))
}

// Constant-time сравнение массивов байт (НФТ-05)
export function timingSafeEqualBytes(a, b) {
  let diff = a.length ^ b.length
  const len = Math.max(a.length, b.length)
  for (let i = 0; i < len; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0)
  }
  return diff === 0
}

// Проверка пароля через PBKDF2-SHA256 (>= 100 000 итераций)
export async function verifyPassword(password, record) {
  if (typeof password !== 'string' || !password.length || password.length > 128 || typeof record !== 'string' || !record.includes('.')) {
    return false
  }
  const parts = record.split('.')
  if (parts.length < 2) return false
  let salt, expected, iterations = 100000
  if (parts.length === 3 && /^\d+$/.test(parts[0])) {
    iterations = Math.max(100000, Number(parts[0]))
    salt = b64ToBytes(parts[1])
    expected = b64ToBytes(parts[2])
  } else {
    salt = b64ToBytes(parts[0])
    expected = b64ToBytes(parts[1])
  }
  if (!salt.length || !expected.length) return false
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    expected.length * 8
  )
  return timingSafeEqualBytes(new Uint8Array(bits), expected)
}

// Защита от брутфорса и Rate Limiting на входе (НФТ-11)
const loginAttempts = new Map()
const WINDOW_MS = 60_000
const MAX_FAILED_ATTEMPTS = 5
const LOCKOUT_BASE_MS = 30_000

export function getClientKey(req, env) {
  const ip =
    req.headers.get('cf-connecting-ip') ||
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    req.headers.get('x-real-ip') ||
    '127.0.0.1'
  const scope = (env?.TEAM_PASSWORD_RECORD || 'default').slice(0, 16)
  return `${scope}|${ip}`
}

export function checkLoginRateLimit(key, now = Date.now()) {
  if (loginAttempts.size > 2000) {
    for (const [k, entry] of loginAttempts) {
      if (entry.lockedUntil < now && now - entry.lastAttempt > WINDOW_MS * 2) loginAttempts.delete(k)
    }
  }
  const entry = loginAttempts.get(key)
  if (!entry) return { allowed: true, retryAfterSec: 0 }
  if (entry.lockedUntil > now) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)) }
  }
  entry.failures = entry.failures.filter(ts => now - ts < WINDOW_MS)
  if (entry.failures.length >= MAX_FAILED_ATTEMPTS) {
    const lockMs = LOCKOUT_BASE_MS * Math.min(8, 2 ** Math.floor((entry.strikes || 1) - 1))
    entry.lockedUntil = now + lockMs
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil(lockMs / 1000)) }
  }
  return { allowed: true, retryAfterSec: 0 }
}

export function recordLoginFailure(key, now = Date.now()) {
  let entry = loginAttempts.get(key)
  if (!entry) {
    entry = { failures: [], lockedUntil: 0, strikes: 0, lastAttempt: now }
    loginAttempts.set(key, entry)
  }
  entry.lastAttempt = now
  entry.failures = entry.failures.filter(ts => now - ts < WINDOW_MS)
  entry.failures.push(now)
  if (entry.failures.length >= MAX_FAILED_ATTEMPTS) {
    entry.strikes = (entry.strikes || 0) + 1
    const lockMs = LOCKOUT_BASE_MS * Math.min(8, 2 ** (entry.strikes - 1))
    entry.lockedUntil = now + lockMs
  }
}

export function clearLoginFailures(key) {
  loginAttempts.delete(key)
}

// HMAC-SHA256 подпись токенов сессий и Presigned URL
const hmacKeyCache = new Map()

async function getHmacKey(env) {
  const secretMaterial = env?.SESSION_SECRET || `bakamachi-v5-secret:${env?.TEAM_PASSWORD_RECORD || 'dev'}`
  let cached = hmacKeyCache.get(secretMaterial)
  if (!cached) {
    cached = crypto.subtle.importKey(
      'raw',
      encoder.encode(secretMaterial),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify']
    )
    hmacKeyCache.set(secretMaterial, cached)
  }
  return cached
}

export async function signHmac(message, env) {
  const key = await getHmacKey(env)
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(message))
  return bytesToB64Url(new Uint8Array(sig))
}

export async function verifyHmac(message, signatureB64Url, env) {
  if (!signatureB64Url || typeof signatureB64Url !== 'string') return false
  try {
    const expected = b64ToBytes(await signHmac(message, env))
    const actual = b64ToBytes(signatureB64Url)
    return timingSafeEqualBytes(expected, actual)
  } catch {
    return false
  }
}

export async function createSessionToken(payload, env, ttlMs = 1000 * 60 * 60 * 24 * 7) {
  const body = {
    unlocked: true,
    member_id: payload.member_id || null,
    iat: Date.now(),
    exp: Date.now() + ttlMs
  }
  const encoded = strToB64Url(JSON.stringify(body))
  const sig = await signHmac(`session.${encoded}`, env)
  return `${encoded}.${sig}`
}

export async function verifySessionToken(token, env) {
  if (typeof token !== 'string' || !token.includes('.')) return null
  const [encoded, sig] = token.split('.')
  if (!encoded || !sig) return null
  if (!(await verifyHmac(`session.${encoded}`, sig, env))) return null
  try {
    const data = JSON.parse(b64UrlToStr(encoded))
    if (!data?.unlocked || typeof data.exp !== 'number' || data.exp < Date.now()) return null
    return data
  } catch {
    return null
  }
}

export function extractTokenFromRequest(req) {
  const auth = req.headers.get('authorization')
  if (auth?.startsWith('Bearer ')) return auth.slice(7).trim()
  const headerToken = req.headers.get('x-session-token')
  if (headerToken) return headerToken.trim()
  const cookieHeader = req.headers.get('cookie') || ''
  for (const part of cookieHeader.split(';')) {
    const [k, ...rest] = part.trim().split('=')
    if (k === 'bakamachi_session') return decodeURIComponent(rest.join('='))
  }
  const url = new URL(req.url)
  const queryToken = url.searchParams.get('token')
  if (queryToken) return queryToken
  return null
}

export function makeSessionCookie(token, isHttps = false, maxAgeSec = 60 * 60 * 24 * 7) {
  const secure = isHttps ? '; Secure' : ''
  if (!token) return `bakamachi_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict${secure}`
  return `bakamachi_session=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Strict${secure}`
}

// Presigned URL подпись для встроенного Object Storage (СТ-10)
export async function createPresignedParams({ method, storageKey, mimeType = '', maxBytes = 0, ttlSec = 900 }, env) {
  const exp = Math.floor(Date.now() / 1000) + ttlSec
  const canonical = `presign|${method.toUpperCase()}|${storageKey}|${exp}|${mimeType}|${maxBytes}`
  const sig = await signHmac(canonical, env)
  return { exp, sig, mimeType, maxBytes }
}

export async function verifyPresignedParams({ method, storageKey, exp, sig, mimeType = '', maxBytes = 0 }, env) {
  const expNum = Number(exp)
  if (!Number.isFinite(expNum) || expNum < Math.floor(Date.now() / 1000)) return false
  const canonical = `presign|${method.toUpperCase()}|${storageKey}|${expNum}|${mimeType}|${Number(maxBytes) || 0}`
  return verifyHmac(canonical, sig, env)
}

// Серверная проверка ролей и прав доступа (RBAC · СТ-18, НФТ-09)
export function isAdmin(member) {
  return Boolean(member && member.is_active && Array.isArray(member.roles) && member.roles.includes('admin'))
}

export function hasRole(member, role) {
  return Boolean(member && member.is_active && Array.isArray(member.roles) && (member.roles.includes(role) || member.roles.includes('admin')))
}

export function getStageAssigneeId(chapter, stepIndex) {
  const fields = ['scout_id', 'cleaner_id', 'translator_id', 'typesetter_id', 'publisher_id']
  return chapter?.[fields[stepIndex]] || null
}

export function canMemberWorkOnStep(member, chapter, stepIndex) {
  if (!member || !member.is_active || !chapter) return false
  if (isAdmin(member)) return true
  const requiredRole = STEP_ROLES[stepIndex]
  if (!requiredRole || !member.roles.includes(requiredRole)) return false
  return getStageAssigneeId(chapter, stepIndex) === member.id
}
