import { randomBytes, pbkdf2Sync } from 'node:crypto'

const password = process.argv[2] || process.env.BAKAMACHI_PASSWORD
if (!password) {
  console.error('Использование: node scripts/hash-password.mjs "ВашПарольКоманды"')
  process.exit(1)
}

const salt = randomBytes(24)
const digest = pbkdf2Sync(password, salt, 100000, 32, 'sha256')
const record = `${salt.toString('base64')}.${digest.toString('base64')}`

console.log('TEAM_PASSWORD_RECORD=' + record)
