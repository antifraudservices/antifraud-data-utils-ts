import { decode, encode } from 'cborg'
import { deflate, Inflate } from 'pako'

const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'
const maxParts = 99
const maxSymbolCharacters = 4296
const maxPayloadBytes = 64 * 1024
const maxEnvelopeBytes = maxPayloadBytes + 4096
const coseSign1Tag = 0xd2
const algorithms = {
  'ML-DSA-44': { coseId: -48, signatureBytes: 2420 },
  'ML-DSA-65': { coseId: -49, signatureBytes: 3309 },
} as const
const cborOptions = { useMaps: true, strict: true, rejectDuplicateMapKeys: true, allowIndefinite: false }

export type PostQuantumCardAlgorithm = keyof typeof algorithms
type SignatureEvidence = Readonly<{
  algorithm: PostQuantumCardAlgorithm
  keyId: Uint8Array
  toBeSigned: Uint8Array
  signature: Uint8Array
}>
type SigningInput = Readonly<{
  algorithm: PostQuantumCardAlgorithm
  keyId: Uint8Array
  payload: Uint8Array
  maxQrCharacters: number
  sign: (data: Uint8Array) => Uint8Array | Promise<Uint8Array>
}>

export function encodeBase45(bytes: Uint8Array): string {
  let text = ''
  for (let offset = 0; offset < bytes.length; offset += 2) {
    const paired = offset + 1 < bytes.length
    const value = paired ? bytes[offset]! * 256 + bytes[offset + 1]! : bytes[offset]!
    text += alphabet[value % 45]! + alphabet[Math.floor(value / 45) % 45]!
    if (paired) text += alphabet[Math.floor(value / 2025)]!
  }
  return text
}

export function decodeBase45(text: string): Uint8Array {
  if (text.length % 3 === 1) throw new TypeError('Invalid base45 length')
  const bytes = new Uint8Array(Math.floor(text.length * 2 / 3))
  for (let offset = 0, written = 0; offset < text.length; offset += 3) {
    const paired = offset + 2 < text.length
    const low = alphabet.indexOf(text[offset]!)
    const middle = alphabet.indexOf(text[offset + 1]!)
    const high = paired ? alphabet.indexOf(text[offset + 2]!) : 0
    const value = low + middle * 45 + high * 2025
    if (low < 0 || middle < 0 || high < 0 || value > (paired ? 65535 : 255)) {
      throw new TypeError('Invalid base45 group')
    }
    if (paired) bytes[written++] = value >> 8
    bytes[written++] = value & 255
  }
  return bytes
}

const prefix = (index: number, count: number) => `PQC${index}/${count}:`

/** COSE Sign1 over the supplied credential bytes, then zlib, Base45 and numbered QR parts. */
export async function writePostQuantumCard(input: SigningInput): Promise<readonly string[]> {
  const profile = Object.hasOwn(algorithms, input.algorithm) ? algorithms[input.algorithm] : undefined
  if (!profile || !validKeyId(input.keyId) || !validPayload(input.payload)) throw new TypeError('Invalid card signing input')
  if (!Number.isInteger(input.maxQrCharacters) || input.maxQrCharacters < 9 || input.maxQrCharacters > maxSymbolCharacters) {
    throw new RangeError('Invalid QR character limit')
  }
  const payload = Uint8Array.from(input.payload)
  const headers = encode(new Map<number, unknown>([[1, profile.coseId], [4, Uint8Array.from(input.keyId)]]))
  const signature = await input.sign(signatureInput(headers, payload))
  if (!(signature instanceof Uint8Array) || signature.length !== profile.signatureBytes) throw new TypeError('Invalid ML-DSA signature size')
  const body = encode([headers, new Map(), payload, signature])
  const cose = new Uint8Array(body.length + 1)
  cose[0] = coseSign1Tag
  cose.set(body, 1)
  const encoded = encodeBase45(deflate(cose))
  for (let count = 1; count <= maxParts; count++) {
    const chunkLength = Math.ceil(encoded.length / count)
    if (prefix(count, count).length + chunkLength > input.maxQrCharacters) continue
    return Object.freeze(Array.from({ length: count }, (_, index) =>
      prefix(index + 1, count) + encoded.slice(index * chunkLength, (index + 1) * chunkLength)))
  }
  throw new RangeError('Card exceeds QR part limit')
}

/** Returns credential bytes only after verification with the caller's trusted issuer key. */
export async function readPostQuantumCard(
  parts: readonly string[],
  verify: (evidence: SignatureEvidence) => boolean | Promise<boolean>,
): Promise<Uint8Array> {
  if (!parts.length || parts.length > maxParts) throw new TypeError('Invalid QR part set')
  const bodies = new Map<number, string>()
  for (const part of parts) {
    const match = part.length <= maxSymbolCharacters && /^PQC([1-9][0-9]?)\/([1-9][0-9]?):(.+)$/u.exec(part)
    if (!match) throw new TypeError('Invalid QR part syntax')
    const index = Number(match[1])
    if (Number(match[2]) !== parts.length || index > parts.length || bodies.has(index)) {
      throw new TypeError('Invalid QR part set')
    }
    bodies.set(index, match[3]!)
  }
  const text = Array.from({ length: parts.length }, (_, index) => bodies.get(index + 1)!).join('')
  if (text.length > maxEnvelopeBytes * 2) throw new RangeError('Compressed card is too large')
  const cose = inflateCard(decodeBase45(text))
  if (cose[0] !== coseSign1Tag) throw new TypeError('Expected tagged COSE Sign1')
  const envelope = decode(cose.subarray(1), cborOptions) as unknown
  if (!Array.isArray(envelope) || envelope.length !== 4) throw new TypeError('Invalid COSE Sign1')
  const [headers, unprotected, payload, signature] = envelope
  if (!(headers instanceof Uint8Array) || headers.length > 96 || !(unprotected instanceof Map) || unprotected.size
    || !validPayload(payload) || !(signature instanceof Uint8Array)) throw new TypeError('Invalid COSE Sign1 fields')
  const protectedHeaders = decode(headers, cborOptions) as unknown
  if (!(protectedHeaders instanceof Map) || protectedHeaders.size !== 2) throw new TypeError('Invalid COSE protected headers')
  const keyId = protectedHeaders.get(4)
  const algorithm = (Object.keys(algorithms) as PostQuantumCardAlgorithm[])
    .find(name => algorithms[name].coseId === protectedHeaders.get(1))
  if (!algorithm || !validKeyId(keyId) || signature.length !== algorithms[algorithm].signatureBytes) {
    throw new TypeError('Invalid COSE algorithm, key ID or signature size')
  }
  if (!await verify({ algorithm, keyId, toBeSigned: signatureInput(headers, payload), signature })) {
    throw new Error('Card signature verification failed')
  }
  return Uint8Array.from(payload)
}

function signatureInput(headers: Uint8Array, payload: Uint8Array): Uint8Array {
  return encode(['Signature1', headers, new Uint8Array(), payload])
}

function validKeyId(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array && value.length > 0 && value.length <= 64
}

function validPayload(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array && value.length > 0 && value.length <= maxPayloadBytes
}

function inflateCard(compressed: Uint8Array): Uint8Array {
  if (compressed.length < 2 || compressed[0]! % 16 !== 8) throw new TypeError('Expected zlib compressed card')
  const inflater = new Inflate({ chunkSize: 4096, windowBits: 15 })
  const append = inflater.onData.bind(inflater)
  let bytes = 0
  inflater.onData = chunk => {
    if (!(chunk instanceof Uint8Array)) throw new TypeError('Expected binary zlib output')
    bytes += chunk.length
    if (bytes > maxEnvelopeBytes) throw new RangeError('Decoded card is too large')
    append(chunk)
  }
  if (!inflater.push(compressed, true) || inflater.err || !(inflater.result instanceof Uint8Array)) {
    throw new TypeError('Invalid zlib compressed card')
  }
  return inflater.result
}
