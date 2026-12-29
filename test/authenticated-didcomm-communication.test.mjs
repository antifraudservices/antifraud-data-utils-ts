// Flow contract: encrypt a genuinely signed batch to the intended receiver, authenticate it against
// one provisioned sender and client, and recover the exact referenced calendar. Reject unsigned,
// substituted, expired and misrouted requests before any operation can be dispatched.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import * as contracts from '../dist/didcomm-contracts.js'
import {CryptographyService} from '../dist/cryptography/index.js'
import {buildDidCommInlineBinaryAttachment} from '../dist/identity-assurance/index.js'

const cryptography = new CryptographyService({
  async getRandomBytes(length) {return randomBytes(length)},
  async digestString(data, algorithm) {return createHash(algorithm.replace('-', '').toLowerCase()).update(data).digest('hex')},
  randomUUID,
})
const [senderEncryption, recipientEncryption, senderSigning, foreignSigning] = await Promise.all([
  cryptography.generateKeyPairMlKem(), cryptography.generateKeyPairMlKem(),
  cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65'), cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65'),
])
const senderKey = {...senderEncryption.publicJWKey, dBytes: senderEncryption.secretKeyBytes}
const recipientKey = {...recipientEncryption.publicJWKey, dBytes: recipientEncryption.secretKeyBytes}
const now = 1800000000
const sender = 'did:example:registered-sender'
const recipient = 'did:example:document-gateway'
const audience = 'https://gateway.example.invalid/communications'
const type = 'https://example.invalid/protocols/communication/1.0/batch'
const clientId = 'registered-device-1'
const calendar = Buffer.from('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n')
const file = buildDidCommInlineBinaryAttachment({id: 'meeting-calendar', mediaType: 'text/calendar', bytes: calendar})
const work = {id: 'index-work', media_type: 'application/vnd.api+json', data: {json: {data: [{type: 'DigitalDocument',
  id: 'exact-invoice', meta: {request: {method: 'GET', operation: 'verify-invoice'}}}]}}}
const id = 'case-1-request-1'
const message = {
  id, type, from: sender, to: [recipient], created_time: now - 1, expires_time: now + 30,
  jti: id, iss: sender, aud: audience, iat: now - 1, exp: now + 30, client_id: clientId,
  body: {data: [{type: 'Communication', id: 'invitation', relationships: {attachments: {
    data: [{type: 'Attachment', id: file.id}],
  }}}, {type: 'Communication', id: 'verification', relationships: {operationDocument: {
    data: {type: 'Attachment', id: work.id},
  }}}]}, attachments: [file, work],
}
const policy = {sender, recipient, audience, messageType: type, clientId, now,
  recipientKeyId: recipientEncryption.publicJWKey.kid, senderSigningKey: senderSigning.publicJWKey,
  maximumEnvelopeBytes: 131072, maximumLifetimeSeconds: 60}
const custody = {
  async decryptForRecipient(encrypted, keyId) {
    assert.equal(keyId, recipientEncryption.publicJWKey.kid)
    return (await cryptography.decryptJwe(encrypted, recipientKey)).decryptedBytes
  },
  verifyJws: cryptography.verifyJws.bind(cryptography),
}

const encrypt = (payload, header = {}) => cryptography.encryptJweToCompact(payload, {
  typ: 'application/didcomm-encrypted+json', cty: 'JWS', enc: 'A256GCM', ...header,
}, senderKey, recipientEncryption.publicJWKey)

async function seal(payload, signer = senderSigning, header = {}, encryptionHeader = {}) {
  const signature = await cryptography.signDataJws(payload, {alg: 'ML-DSA-65', kid: senderSigning.publicJWKey.kid, ...header},
    signer.secretKeyBytes)
  return encrypt(cryptography.jwsToCompact(signature), encryptionHeader)
}

test('opens a signed and encrypted batch and returns only verified dispatch bindings and entries', async () => {
  const opened = await contracts.openVerifiedDidCommCommunicationBatch(await seal(message), policy, custody)
  assert.equal(opened.messageId, id)
  assert.equal(opened.threadId, id)
  assert.equal(opened.expiresAt, now + 30)
  assert.deepEqual(opened.entries.map(entry => entry.communication.id), ['invitation', 'verification'])
  assert.deepEqual(Buffer.from(opened.entries[0].attachments[0].data.base64, 'base64url'), calendar)
  assert.equal(opened.entries[1].operations[0].meta.request.method, 'GET')
})

test('rejects plaintext, an encrypted unsigned message and a substituted registered signature', async () => {
  const requests = [JSON.stringify(message), await encrypt(message), await seal(message, foreignSigning, {
    jwk: foreignSigning.publicJWKey,
  }), await seal(message, senderSigning, {kid: foreignSigning.publicJWKey.kid})]
  for (const encrypted of requests) {
    await assert.rejects(() => contracts.openVerifiedDidCommCommunicationBatch(encrypted, policy, custody),
      /Invalid encrypted Communication batch/u)
  }
})

test('rejects mismatched identities, authorization scope and stale or misbound identifiers even with a valid signature', async () => {
  for (const claims of [
    {iss: 'did:example:other'}, {from: 'did:example:other'}, {to: [recipient, 'did:example:other']},
    {aud: 'https://gateway.example.invalid/another-route'}, {aud: [audience]}, {client_id: 'other-device'},
    {type: 'https://example.invalid/other-protocol'}, {id: 'different-message'}, {jti: ''},
    {exp: now, expires_time: now}, {exp: now + 120, expires_time: now + 120}, {created_time: now - 2},
  ]) {
    const encrypted = await seal({...message, ...claims})
    await assert.rejects(() => contracts.openVerifiedDidCommCommunicationBatch(encrypted, policy, custody),
      /Invalid encrypted Communication batch/u)
  }
})

test('requires a bounded compact envelope and valid attachment bindings after cryptographic verification', async () => {
  const oversized = await seal(message)
  const compressed = await seal(message, senderSigning, {}, {zip: 'DEF'})
  const malformed = await seal({...message, attachments: [work]})
  assert.equal((await contracts.openVerifiedDidCommCommunicationBatch(oversized, policy, custody)).messageId, id)
  const tampered = oversized.split('.')
  tampered[3] = (tampered[3][0] === 'A' ? 'B' : 'A') + tampered[3].slice(1)
  for (const [encrypted, limits] of [[oversized, {maximumEnvelopeBytes: oversized.length - 1}], [compressed, {}],
    [tampered.join('.'), {}], [malformed, {}]]) {
    await assert.rejects(() => contracts.openVerifiedDidCommCommunicationBatch(encrypted, {...policy, ...limits}, custody),
      /Invalid encrypted Communication batch/u)
  }
})

test('refuses a different recipient key before asking the custody adapter to open the envelope', async () => {
  let requests = 0
  const encrypted = await seal(message)
  await assert.rejects(() => contracts.openVerifiedDidCommCommunicationBatch(encrypted,
    {...policy, recipientKeyId: senderEncryption.publicJWKey.kid}, {...custody, async decryptForRecipient(...args) {
      requests++
      return custody.decryptForRecipient(...args)
    }}), /Invalid encrypted Communication batch/u)
  assert.equal(requests, 0)
})
