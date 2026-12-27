import {Content} from './cryptography/content.js'

export function decodePortableEvidenceBytes(value: unknown, maximumBytes: number): Uint8Array {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0
    || value.length > Math.ceil(maximumBytes / 3) * 4 || /[^A-Za-z0-9+/=]/u.test(value)) {
    throw new TypeError('Invalid packaged evidence bytes.')
  }
  const unpadded = value.replace(/={1,2}$/u, '')
  if (unpadded.includes('=') || unpadded.length % 4 === 1) throw new TypeError('Invalid packaged evidence bytes.')
  const bytes = Content.base64ToBytes(value.replaceAll('+', '-').replaceAll('/', '_'))
  if (!bytes.length || bytes.length > maximumBytes) throw new TypeError('Invalid packaged evidence size.')
  return bytes
}
