// Flow contract: sign a synthetic credential, split its compressed COSE bytes into Base45 QR parts and verify only a complete, authentic card.
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto'
import test from 'node:test'
import { inflateSync } from 'node:zlib'
import { decode, encode } from 'cborg'
import {
  decodeBase45,
  encodeBase45,
  readPostQuantumCard,
  writePostQuantumCard,
} from '../dist/cryptography/post-quantum-card-qr.js'

const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-44')
const keyId = new Uint8Array([1, 2, 3])
const payload = new TextEncoder().encode(JSON.stringify({ credentialSubject: { result: 'synthetic' } }))
const issue = (value = payload, maxQrCharacters = 1990) => writePostQuantumCard({
  algorithm: 'ML-DSA-44', keyId, payload: value, maxQrCharacters,
  sign: bytes => sign(null, bytes, privateKey),
})
const read = parts => readPostQuantumCard(parts, evidence => {
  assert.equal(evidence.algorithm, 'ML-DSA-44')
  assert.deepEqual(evidence.keyId, keyId)
  return verify(null, evidence.toBeSigned, publicKey, evidence.signature)
})

test('matches the RFC 9285 vectors and rejects invalid values', () => {
  assert.equal(encodeBase45(new TextEncoder().encode('AB')), 'BB8')
  assert.equal(encodeBase45(new TextEncoder().encode('Hello!!')), '%69 VD92EX0')
  assert.equal(new TextDecoder().decode(decodeBase45('%69 VD92EX0')), 'Hello!!')
  assert.deepEqual(decodeBase45(encodeBase45(Uint8Array.of(255))), Uint8Array.of(255))
  for (const value of ['A', ':::','::','bb8','AB\n']) assert.throws(() => decodeBase45(value), /base45/)
})

test('recovers a verified card from two numbered symbols in either order', async () => {
  const parts = await issue()
  assert.equal(parts.length, 2)
  assert.match(parts[0], /^PQC1\/2:/)
  assert.match(parts[1], /^PQC2\/2:/)
  assert(parts.every(part => part.length <= 1990))
  assert.deepEqual(await read([...parts].reverse()), payload)
  await assert.rejects(read([parts[0]]), /part set/)
  await assert.rejects(read([parts[0], parts[0]]), /part set/)
  await assert.rejects(readPostQuantumCard(parts, () => false), /signature/)
  const differentCard = await issue(new TextEncoder().encode('other credential'))
  await assert.rejects(read([parts[0], differentCard[1]]))
})

test('uses further numbered symbols when the first two are too small', async () => {
  const payload = new Uint8Array(randomBytes(1000))
  const parts = await issue(payload, 1200)
  assert(parts.length > 2)
  assert(parts.every((part, index) => part.startsWith(`PQC${index + 1}/${parts.length}:`) && part.length <= 1200))
  assert.deepEqual(await read(parts), payload)
})

test('emits a standard zlib-wrapped tagged COSE Sign1 with an ML-DSA-44 protected header', async () => {
  const parts = await issue()
  const body = parts.map(part => part.slice(part.indexOf(':') + 1)).join('')
  const binary = inflateSync(decodeBase45(body))
  assert.equal(binary[0], 0xd2)
  const [protectedBytes, unprotected, message, signature] = decode(binary.subarray(1), { useMaps: true })
  assert.equal(Buffer.from(protectedBytes).toString('hex'), 'a201382f0443010203')
  assert.equal(unprotected.size, 0)
  assert.deepEqual(message, payload)
  assert.equal(signature.length, 2420)
  assert(verify(null, encode(['Signature1', protectedBytes, new Uint8Array(), message]), publicKey, signature))
})
