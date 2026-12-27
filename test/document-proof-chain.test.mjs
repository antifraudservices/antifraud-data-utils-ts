// Flow contract: the recipient verifies all required detached ML-DSA-65 proofs of the exact unsigned manifest. An ordered countersignature binds the immediately preceding proof, no matter which QR part was scanned first. Missing, substituted, reordered, mixed and independently signed evidence fail under the ordered policy.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService, decodePostQuantumDetachedProofQr, encodePostQuantumDetachedProofQr} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import {buildDocumentCountersignaturePayload, verifyDocumentProofSet} from '../dist/document-proof-chain.js'

const cryptography = new CryptographyService({
  async getRandomBytes(count) { return randomBytes(count) },
  async digestString(value, algorithm) { return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex') },
  randomUUID,
})
const manifest = Buffer.from('{"credentialSubject":{"id":"urn:example:exact-contract-version"}}')
const nextManifest = Buffer.from(manifest.toString().replace('exact-contract-version', 'updated-contract-version'))
const [first, second, third] = await Promise.all(['seller', 'buyer', 'reviewer'].map(async actor => {
  const {publicJWKey, secretKeyBytes} = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const key = {...publicJWKey, kid: `did:web:example.invalid:${actor}#key`}
  const kidHeader = kid => Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid, b64: false, crit: ['b64']})).toString('base64url')
  return {key, async sign(payload, kid = key.kid) {
    const header = kidHeader(kid)
    const signature = await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), payload]), secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(signature).toString('base64url')
  }}
}))
const verify = (policy, proofs, bytes = manifest, requiredSignerKeys = [first.key, second.key]) =>
  verifyDocumentProofSet({policy, manifestBytes: bytes, requiredSignerKeys, detachedProofs: proofs}, cryptography)

test('verifies independent signer proofs without imposing a presentation order', async () => {
  const [a, b] = await Promise.all([first.sign(manifest), second.sign(manifest)])
  await verify('independent', [b, a])
  await assert.rejects(verify('independent', [b, b]))
  await assert.rejects(verify('independent', [b, a], nextManifest))
  await assert.rejects(verify('independent', [await first.sign(manifest, second.key.kid), a]))
})

test('verifies an exact ordered chain and rejects replacement or wrong order even for a valid signature', async () => {
  const a = await first.sign(manifest)
  const payload = buildDocumentCountersignaturePayload(manifest, a)
  const cid = input => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(input).digest())
  assert.equal(new TextDecoder().decode(payload),
    JSON.stringify(['document-countersignature-v1', cid(manifest), cid(a)]))
  const b = await second.sign(payload)
  const c = await third.sign(buildDocumentCountersignaturePayload(manifest, b))
  const restored = decodePostQuantumDetachedProofQr(encodePostQuantumDetachedProofQr(b).toReversed())
  await verify('ordered', [a, restored])
  await verify('ordered', [a, b, c], manifest, [first.key, second.key, third.key])
  await assert.rejects(verify('ordered', [a, c, b], manifest, [first.key, second.key, third.key]))
  await assert.rejects(verify('ordered', [restored, a]))
  await assert.rejects(verify('ordered', [a]))
  await assert.rejects(verify('ordered', [a, restored], nextManifest))
  await assert.rejects(verify('ordered', [a, await second.sign(manifest)]))
  const replacement = await first.sign(manifest)
  assert.notEqual(replacement, a)
  await assert.rejects(verify('ordered', [replacement, restored]))
  await assert.rejects(verify('independent', [a, restored]))
})

test('requires distinct authorized public keys, even when one key has two identifiers', async () => {
  const renamed = {...first.key, kid: second.key.kid}
  const a = await first.sign(manifest)
  const b = await first.sign(buildDocumentCountersignaturePayload(manifest, a), renamed.kid)
  await assert.rejects(verify('ordered', [a, b], manifest, [first.key, renamed]))
})
