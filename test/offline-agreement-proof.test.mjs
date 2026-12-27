// Flow contract: verify both independent signatures or an ordered countersignature over the exact agreement version. Read the pairs in either scan order. Reject replacement documents, substituted agreement versions, an incomplete signatory policy, cross-profile issuer status, expired trust, a revoked signer and an independently signed proof supplied to the ordered policy. Both policies survive portable download encoding with independently provisioned trust.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService, encodePostQuantumDetachedProofQr} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import {buildDocumentCountersignaturePayload} from '../dist/document-proof-chain.js'
import {encodeOfflineInvoiceTrustSnapshot} from '../dist/offline-invoice-proof.js'
import * as agreement from '../dist/offline-agreement-proof.js'
const {decodeAgreementManifest, encodeAgreementManifest, encodeOfflineAgreementSignerStatus, verifyOfflineAgreementProof} = agreement

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, alg) {return createHash(alg.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const cid = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const now = 1_801_000_000_000
const original = Buffer.from('Synthetic agreement document')
const agreementReference = 'agreement:synthetic-feed-contract'
const parties = ['org:feed-supplier', 'org:farm']

async function signer(kid) {
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const key = {...publicJWKey, kid}
  return {key, async sign(bytes) {
    const head = Buffer.from(JSON.stringify({alg: key.alg, kid, b64: false, crit: ['b64']})).toString('base64url')
    const proof = await crypto.signBytes(Buffer.concat([Buffer.from(head + '.'), bytes]), secretKeyBytes, key.alg)
    return head + '..' + Buffer.from(proof).toString('base64url')
  }, close: () => secretKeyBytes.fill(0)}
}

test('checks an independently provisioned agreement policy and two QR proof pairs offline', async t => {
  const [root, supplier, farm] = await Promise.all(['authority:contract', 'supplier:signer', 'farm:signer'].map(signer))
  t.after(() => [root, supplier, farm].forEach(actor => actor.close()))
  const trustScope = 'trust:farm-agreements'
  const fields = {agreementReference, documentContentId: cid(original), requiredSigners: parties}
  const document = encodeAgreementManifest({...fields, signing: 'ordered'})
  const independent = encodeAgreementManifest({...fields, signing: 'independent'})
  assert.deepEqual(decodeAgreementManifest(document).manifest, {...fields, signing: 'ordered'})
  assert.throws(() => decodeAgreementManifest(Buffer.concat([document, Buffer.from(' ')])))
  const expected = {
    agreementReference, manifestVersion: cid(document), signing: 'ordered', now,
    requiredSigners: parties.map(reference => ({
      reference, trust: {key: root.key, scope: trustScope, minimumRevision: 2, maxAgeMs: 1000},
    })),
  }
  const claims = (key, issuerReference) => ({
    issuerReference, key, revision: 2, issuedAt: now - 100, validUntil: now + 1000, scope: trustScope, status: 'active',
  })
  async function snapshot(actor, reference, changes, encode = encodeOfflineAgreementSignerStatus) {
    const bytes = encode({...claims(actor.key, reference), ...changes})
    return {bytes, proof: await root.sign(bytes)}
  }
  const status = [await snapshot(supplier, parties[0]), await snapshot(farm, parties[1], {issuedAt: now - 50})]
  const first = await supplier.sign(document)
  const second = await farm.sign(buildDocumentCountersignaturePayload(document, first))
  const codes = [encodePostQuantumDetachedProofQr(first).toReversed(), encodePostQuantumDetachedProofQr(second)]
  const inputs = {manifestBytes: document, original, signerStatus: status.toReversed(), qrSets: codes.toReversed()}
  const verify = (changes = {}, policy = expected) => verifyOfflineAgreementProof({...inputs, ...changes}, policy, crypto)
  assert.deepEqual(await verify(), {status: 'verified', manifestVersion: cid(document), documentContentId: cid(original),
    signing: 'ordered', verifiedSigners: parties, trustAsOf: now - 100})
  const portable = {manifestBytes: document, original, signerStatus: status, qrSets: codes}
  const downloaded = agreement.encodeOfflineAgreementPackage(portable)
  assert.deepEqual(await verifyOfflineAgreementProof(agreement.decodeOfflineAgreementPackage(downloaded), expected, crypto), await verify())
  const wire = JSON.parse(Buffer.from(downloaded))
  assert.throws(() => agreement.decodeOfflineAgreementPackage(Buffer.from(JSON.stringify({...wire, policy: expected}))), TypeError)
  assert.throws(() => agreement.decodeOfflineAgreementPackage(Buffer.from(JSON.stringify({...wire, original: ''}))), TypeError)
  assert.throws(() => agreement.encodeOfflineAgreementPackage({...portable, signerStatus: []}), TypeError)
  const flatCodes = await Promise.all([supplier, farm].map(async actor => encodePostQuantumDetachedProofQr(await actor.sign(independent))))
  const result = await verify({manifestBytes: independent, qrSets: flatCodes.toReversed()},
    {...expected, signing: 'independent', manifestVersion: cid(independent)})
  assert.equal(result.status, 'verified')
  const independentPackage = agreement.encodeOfflineAgreementPackage({...portable, manifestBytes: independent, qrSets: flatCodes})
  assert.equal((await verifyOfflineAgreementProof(agreement.decodeOfflineAgreementPackage(independentPackage),
    {...expected, signing: 'independent', manifestVersion: cid(independent)}, crypto)).status, 'verified')
  assert.deepEqual(await verify({original: Buffer.from('Different agreement')}), {status: 'original-invalid'})
  assert.deepEqual(await verify({manifestBytes: independent}), {status: 'agreement-policy-mismatch'})
  assert.deepEqual(await verify({}, {...expected, requiredSigners: expected.requiredSigners.slice(0, 1)}),
    {status: 'agreement-policy-mismatch'})
  assert.deepEqual(await verify({qrSets: [codes[0]]}), {status: 'proof-incomplete'})
  assert.deepEqual(await verify({qrSets: [codes[0], [codes[1][0], codes[0][0]]]}), {status: 'proof-invalid'})
  assert.deepEqual(await verify({qrSets: [codes[0], encodePostQuantumDetachedProofQr(await farm.sign(document))]}),
    {status: 'proof-invalid'})
  assert.deepEqual(await verify({signerStatus: status.slice(0, 1)}), {status: 'trust-missing'})
  assert.deepEqual(await verify({signerStatus: [status[0], status[0]]}), {status: 'trust-invalid'})
  assert.deepEqual(await verify({signerStatus: [status[0], await snapshot(farm, parties[1], {status: 'revoked'})]}),
    {status: 'signer-revoked', signerReference: parties[1]})
  assert.deepEqual(await verify({signerStatus: [status[0], await snapshot(farm, parties[1], {revision: 1})]}),
    {status: 'trust-stale', signerReference: parties[1]})
  assert.deepEqual(await verify({signerStatus: [status[0], await snapshot(farm, parties[1], {}, encodeOfflineInvoiceTrustSnapshot)]}),
    {status: 'trust-invalid'})
})
