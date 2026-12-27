// Flow contract: with no network adapters, verify a printed invoice proof against an exact local file and a signed, fresh issuer status snapshot. Partial originals never produce a complete result. Wrong trust scope, revoked issuer, rollback, stale snapshots and substituted files or QR parts cannot produce a verified result.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService, decodePostQuantumDetachedProofQr, encodePostQuantumDetachedProofQr} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import {encodeInvoiceDocumentManifest} from '../dist/invoice-document-manifest.js'
import * as offline from '../dist/offline-invoice-proof.js'
const {encodeOfflineInvoiceTrustSnapshot, verifyOfflineInvoiceProof} = offline

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const now = 1_800_000_000_000
const originals = ['invoice XML', 'invoice PDF', Buffer.from([0xfb, 0xff, 0x3f])].map(value => {
  const bytes = Buffer.from(value)
  return {contentId: cid(bytes), bytes}
})
const issuerReference = 'org:feed-supplier'
const manifestBytes = encodeInvoiceDocumentManifest({
  issuerReference, invoiceReference: 'BILL-42',
  documents: [
    {role: 'invoice-ubl', documentReference: 'BILL-42', mediaType: 'application/xml', contentId: originals[0].contentId},
    {role: 'invoice-pdf', documentReference: 'BILL-42', mediaType: 'application/pdf', contentId: originals[1].contentId},
    {role: 'receipt', documentReference: 'RECEIPT-42', mediaType: 'application/pdf', contentId: originals[2].contentId},
  ],
})
async function signer(kid) {
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const key = {...publicJWKey, kid}
  return {key, async sign(payload) {
    const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid, b64: false, crit: ['b64']})).toString('base64url')
    const signature = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), payload]), secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(signature).toString('base64url')
  }}
}

test('checks the QR pair, signed trust and what exact originals the verifier has offline', async () => {
  const authority = await signer('urn:example:trust-authority')
  const issuer = await signer('urn:example:feed-supplier')
  const unrelated = await signer('urn:example:unrelated')
  const claims = {scope: 'trust:accounting-pilot', revision: 7, issuedAt: now - 10,
    validUntil: now + 5_000, issuerReference, status: 'active', key: issuer.key}
  async function snapshot(changes = {}, root = authority) {
    const bytes = encodeOfflineInvoiceTrustSnapshot({...claims, ...changes})
    return {bytes, proof: await root.sign(bytes)}
  }
  const signed = await snapshot()
  const detached = await issuer.sign(manifestBytes)
  const qr = encodePostQuantumDetachedProofQr(detached)
  const trust = {key: authority.key, scope: claims.scope, minimumRevision: 7, maxAgeMs: 10_000, now}
  const request = {manifestBytes, qrParts: [...qr].reverse(), snapshot: signed, originals}
  const verify = (input = {}, policy = trust) => verifyOfflineInvoiceProof({...request, ...input}, policy, crypto)
  for (const [files, status] of [[originals, 'verified-complete'], [[originals[1]], 'verified-originals']]) {
    assert.deepEqual(await verify({originals: files}), {
      status, manifestVersion: cid(manifestBytes), trustAsOf: claims.issuedAt,
      verifiedOriginals: files.length, expectedOriginals: 3,
    })
  }
  const payload = {
    profile: 'offline-invoice-package-v1', manifest: Buffer.from(manifestBytes).toString('base64'), proof: detached,
    snapshot: {bytes: Buffer.from(signed.bytes).toString('base64'), proof: signed.proof},
    originals: originals.map(original => ({contentId: original.contentId, bytes: original.bytes.toString('base64')})),
  }
  const decodePackage = input => offline.decodeOfflineInvoicePackage(Buffer.from(JSON.stringify(input)))
  assert.match(payload.originals[2].bytes, /[+/]/u)
  const reopened = decodePackage(payload)
  assert.deepEqual(reopened.qrParts, qr)
  assert.equal((await verifyOfflineInvoiceProof(reopened, trust, crypto)).status, 'verified-complete')
  assert.throws(() => decodePackage({...payload, authority: unrelated.key}))
  assert.throws(() => decodePackage({...payload, originals: payload.originals.with(0, {
    contentId: originals[0].contentId, bytes: 'https://example.invalid/file',
  })}))
  assert.throws(() => decodePackage({...payload, manifest: 'YQ'}))
  assert.deepEqual(await verify({originals: []}), {status: 'invoice-original-missing'})
  assert.deepEqual(await verify({originals: [originals[2]]}), {status: 'invoice-original-missing'})
  assert.deepEqual(await verify({manifestBytes: undefined}), {status: 'manifest-missing'})
  assert.deepEqual(await verify({qrParts: [qr[1]]}), {status: 'proof-incomplete'})
  assert.deepEqual(await verify({qrParts: [qr[0], qr[0]]}), {status: 'proof-invalid'})
  const substituted = encodePostQuantumDetachedProofQr(await unrelated.sign(manifestBytes))
  assert.deepEqual(await verify({qrParts: [qr[0], substituted[1]]}), {status: 'proof-invalid'})
  assert.deepEqual(await verify({originals: originals.with(1, {...originals[1], bytes: originals[0].bytes})}), {status: 'original-invalid'})
  assert.deepEqual(await verify({snapshot: undefined}), {status: 'trust-missing'})
  assert.deepEqual(await verify({}, {...trust, now: claims.validUntil}), {status: 'trust-stale'})
  assert.deepEqual(await verify({}, {...trust, minimumRevision: 8}), {status: 'trust-stale'})
  assert.deepEqual(await verify({snapshot: await snapshot({}, unrelated)}), {status: 'trust-invalid'})
  assert.deepEqual(await verify({snapshot: await snapshot({scope: 'trust:other-accounting'})}), {status: 'trust-invalid'})
  assert.deepEqual(await verify({snapshot: await snapshot({issuerReference: 'org:other-supplier'})}), {status: 'trust-invalid'})
  assert.deepEqual(await verify({snapshot: await snapshot({status: 'revoked'})}), {status: 'issuer-revoked'})
  assert.deepEqual(await verify({snapshot: {...signed, bytes: Buffer.concat([signed.bytes, Buffer.from(' ')] )}}), {status: 'trust-invalid'})
  assert.throws(() => encodeOfflineInvoiceTrustSnapshot({...claims, key: {...issuer.key, priv: 'private'}}))
})

test('checks all transaction-bound recipient acceptances with pinned offline authority and no legacy downgrade', async () => {
  const {encodeFulfillmentAcceptance} = await import('../dist/fulfillment-acceptance.js')
  const authority = await signer('authority:accounting')
  const supplier = await signer('supplier:invoice')
  const receiver = await signer('receiver:warehouse')
  const other = await signer('receiver:other')
  const receiverReference = 'org:warehouse'
  const scope = 'trust:accounting'
  const issuerStatus = encodeOfflineInvoiceTrustSnapshot({scope, revision: 7, issuedAt: now - 10,
    validUntil: now + 5_000, issuerReference, status: 'active', key: supplier.key})
  const base = {manifestBytes, qrParts: encodePostQuantumDetachedProofQr(await supplier.sign(manifestBytes)),
    snapshot: {bytes: issuerStatus, proof: await authority.sign(issuerStatus)}, originals}
  const policy = {scope, key: authority.key, minimumRevision: 7, maxAgeMs: 10_000, now, requireFulfillment: true}
  const contentId = originals[2].contentId
  const claims = {scope, revision: 7, issuedAt: now - 20, validUntil: now + 4_000,
    manifestVersion: cid(manifestBytes), requirements: [{contentId, receiverReference, key: receiver.key}]}
  async function decision(changes = {}, signer = authority) {
    const bytes = offline.encodeOfflineFulfillmentTrustSnapshot({...claims, ...changes})
    return {bytes, proof: await signer.sign(bytes)}
  }
  const detached = await receiver.sign(encodeFulfillmentAcceptance({supplierReference: issuerReference,
    receiverReference, role: 'receipt', documentReference: 'RECEIPT-42', contentId}))
  const snapshot = await decision()
  const fulfillment = {snapshot, proofs: [{contentId, proof: detached}]}
  const verify = (changes = {}, trust = policy) => verifyOfflineInvoiceProof({...base, fulfillment, ...changes}, trust, crypto)
  const good = await verify()
  assert.equal(good.status, 'verified-complete')
  assert.deepEqual(good.fulfillment, {verifiedOriginals: 1, trustAsOf: claims.issuedAt, validUntil: claims.validUntil})
  assert.deepEqual(await verify({fulfillment: {...fulfillment, proofs: [
    {contentId, qrParts: encodePostQuantumDetachedProofQr(detached).toReversed()},
  ]}}), good)
  assert.equal((await verify({fulfillment: {...fulfillment, proofs: [
    {contentId, qrParts: base.qrParts},
  ]}})).status, 'fulfillment-invalid')
  const legacy = {profile: 'offline-invoice-package-v1', manifest: Buffer.from(manifestBytes).toString('base64'),
    proof: offlineProof(base.qrParts), snapshot: printable(base.snapshot), originals: originals.map(original => ({
      contentId: original.contentId, bytes: original.bytes.toString('base64'),
    }))}
  const pack = {...legacy, profile: 'offline-invoice-package-v2', fulfillment: {snapshot: printable(snapshot), proofs: fulfillment.proofs}}
  const decode = value => offline.decodeOfflineInvoicePackage(Buffer.from(JSON.stringify(value)))
  assert.deepEqual(await verifyOfflineInvoiceProof(decode(pack), policy, crypto), good)
  assert.equal((await verifyOfflineInvoiceProof(decode(legacy), policy, crypto)).status, 'fulfillment-missing')
  assert.throws(() => decode({...pack, fulfillment: undefined}))
  for (const [changes, expected] of [
    [{fulfillment: undefined}, 'fulfillment-missing'],
    [{fulfillment: {...fulfillment, proofs: []}}, 'fulfillment-invalid'],
    [{fulfillment: {...fulfillment, proofs: [{contentId, proof: await supplier.sign(Buffer.from('different statement'))}]}}, 'fulfillment-invalid'],
    [{fulfillment: {...fulfillment, snapshot: await decision({}, other)}}, 'fulfillment-trust-invalid'],
    [{fulfillment: {...fulfillment, snapshot: await decision({manifestVersion: cid(Buffer.from('different invoice'))})}}, 'fulfillment-trust-invalid'],
    [{fulfillment: {...fulfillment, snapshot: await decision({scope: 'trust:other'})}}, 'fulfillment-trust-invalid'],
    [{fulfillment: {...fulfillment, snapshot: await decision({revision: 6})}}, 'fulfillment-trust-stale'],
    [{fulfillment: {...fulfillment, snapshot: await decision({validUntil: now})}}, 'fulfillment-trust-stale'],
    [{fulfillment: {...fulfillment, snapshot: await decision({requirements: [{contentId, receiverReference, key: supplier.key}]})}}, 'fulfillment-invalid'],
    [{originals: originals.slice(0, 2)}, 'fulfillment-invalid'],
  ]) assert.equal((await verify(changes)).status, expected)
})

function printable(snapshot) {
  return {bytes: Buffer.from(snapshot.bytes).toString('base64'), proof: snapshot.proof}
}

function offlineProof(parts) {
  return decodePostQuantumDetachedProofQr(parts)
}
