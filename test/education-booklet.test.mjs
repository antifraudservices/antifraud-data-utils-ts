// Flow contract: an education booklet contains only the selected credential versions for one holder. Each source proof and status is checked with authority configured separately for that issuer. A changed original, missing entry, stale status or status for another credential prevents a complete result.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService, encodePostQuantumDetachedProofQr} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import * as booklet from '../dist/education-booklet.js'

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const now = 1_800_000_000_000
const subjectReference = 'urn:example:credential-holder'
const scope = 'trust:education-lab'

async function signer(kid) {
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  return {key: {...publicJWKey, kid}, close: () => secretKeyBytes.fill(0), async sign(bytes) {
    const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid, b64: false, crit: ['b64']})).toString('base64url')
    const proof = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]), secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(proof).toString('base64url')
  }}
}

test('decodes the approved qualification manifest without accepting a rewritten version', () => {
  const manifest = {qualificationReference: 'qualification:college', subjectReference, issuerReference: 'org:college',
    type: 'degree', classification: {system: 'urn:example:qualification-catalog', code: 'degree'},
    documents: [{role: 'credential-pdf', mediaType: 'application/pdf', contentId: cid('original')}]}
  const bytes = booklet.encodeEducationCredentialManifest(manifest)
  const decoded = booklet.decodeEducationCredentialManifest(bytes)
  assert.deepEqual(decoded.manifest, manifest)
  assert.deepEqual(decoded.bytes, bytes)
  assert.throws(() => booklet.decodeEducationCredentialManifest(Buffer.from(Buffer.from(bytes).toString() + '\n')))
})

test('verifies exact selected education originals across independently trusted issuers', async t => {
  const [statusAuthority, college, academy] = await Promise.all(['status:key', 'college:key', 'academy:key'].map(signer))
  t.after(() => [statusAuthority, college, academy].forEach(entry => entry.close()))
  async function prepare(issuer, name, type, fileInputs, holder = subjectReference) {
    const issuerReference = 'org:' + name
    const originals = fileInputs.map(([role, mediaType, value]) => {
      const bytes = Buffer.from(value)
      return {role, mediaType, contentId: cid(bytes), bytes}
    })
    const manifest = booklet.encodeEducationCredentialManifest({
      qualificationReference: 'qualification:' + name, subjectReference: holder, issuerReference, type,
      classification: {system: 'urn:example:qualification-catalog', code: name},
      documents: originals.map(({role, mediaType, contentId}) => ({role, mediaType, contentId})),
    })
    const version = cid(manifest)
    const trust = {key: statusAuthority.key, scope, now, maxAgeMs: 1000, minimumRevision: 2}
    async function status(changes = {}, forVersion = version) {
      const bytes = booklet.encodeEducationCredentialStatus(forVersion, {
        scope, issuerReference, key: issuer.key, status: 'active', issuedAt: now - 20, validUntil: now + 1000,
        revision: 2, ...changes,
      })
      return {bytes, proof: await statusAuthority.sign(bytes)}
    }
    const qrParts = encodePostQuantumDetachedProofQr(await issuer.sign(manifest)).toReversed()
    return {version, trust, status, issuerReference, item: {manifest, originals, qrParts, snapshot: await status()}}
  }
  const diploma = await prepare(college, 'college', 'degree', [
    ['credential-pdf', 'application/pdf', 'Original diploma PDF'], ['credential-json', 'application/json', 'Issued structured diploma'],
  ])
  const training = await prepare(academy, 'academy', 'training', [
    ['credential-pdf', 'application/pdf', 'Original training PDF'],
  ])
  const index = booklet.encodeEducationBooklet({subjectReference, credentialVersions: [diploma.version, training.version]})
  const policy = {subjectReference, bookletVersion: cid(index),
    resolveTrust: async issuer => [diploma, training].find(entry => entry.issuerReference === issuer)?.trust}
  const input = {index, credentials: [training.item, diploma.item]}
  const verify = (overrides = {}, settings = policy) => booklet.verifyEducationBooklet({...input, ...overrides}, settings, crypto)
  const result = await verify()
  assert.equal(result.status, 'verified')
  assert.deepEqual(result.entries.map(entry => [entry.credentialVersion, entry.status, entry.verifiedOriginals]), [
    [diploma.version, 'verified', 2], [training.version, 'verified', 1],
  ])
  const base64 = bytes => Buffer.from(bytes).toString('base64')
  const portable = {profile: 'offline-education-booklet-v1', bookletVersion: cid(index), index: base64(index),
    credentials: input.credentials.map(({manifest, originals, qrParts, snapshot}) => ({
      manifest: base64(manifest), originals: originals.map(({contentId, bytes}) => ({contentId, bytes: base64(bytes)})),
      qrParts, snapshot: {bytes: base64(snapshot.bytes), proof: snapshot.proof},
    }))}
  const open = value => booklet.decodeEducationBookletPackage(Buffer.from(JSON.stringify(value)))
  assert.equal((await booklet.verifyEducationBooklet(open(portable), policy, crypto)).status, 'verified')
  assert.throws(() => open({...portable, bookletVersion: diploma.version}))
  assert.throws(() => open({...portable, trust: college.key}))
  assert.throws(() => open({...portable, credentials: [...portable.credentials, portable.credentials[0]]}))
  assert.deepEqual(await verify({}, {...policy, subjectReference: 'urn:example:someone-else'}), {status: 'selection-mismatch'})
  assert.deepEqual(await verify({credentials: [...input.credentials, diploma.item]}), {status: 'selection-mismatch'})
  const anotherHolder = await prepare(academy, 'academy', 'training', [
    ['credential-pdf', 'application/pdf', 'Different holder record'],
  ], 'urn:example:different-holder')
  const corruptedSelection = booklet.encodeEducationBooklet({subjectReference,
    credentialVersions: [diploma.version, anotherHolder.version]})
  assert.deepEqual(await verify({index: corruptedSelection, credentials: [diploma.item, anotherHolder.item]},
    {...policy, bookletVersion: cid(corruptedSelection)}), {status: 'selection-mismatch'})
  const missing = await verify({credentials: [training.item]})
  assert.equal(missing.status, 'incomplete')
  assert.equal(missing.entries[0].status, 'credential-missing')
  const modified = {...diploma.item, originals: [{...diploma.item.originals[0], bytes: Buffer.from('changed diploma')}, diploma.item.originals[1]]}
  assert.equal((await verify({credentials: [training.item, modified]})).entries[0].status, 'original-invalid')
  const revoked = {...training.item, snapshot: await training.status({status: 'revoked'})}
  assert.equal((await verify({credentials: [revoked, diploma.item]})).entries[1].status, 'credential-revoked')
  const wrongVersion = {...training.item, snapshot: await training.status({}, diploma.version)}
  assert.equal((await verify({credentials: [wrongVersion, diploma.item]})).entries[1].status, 'trust-invalid')
  const stale = {...training.item, snapshot: await training.status({revision: 1})}
  assert.equal((await verify({credentials: [stale, diploma.item]})).entries[1].status, 'trust-stale')
  assert.equal((await verify({}, {...policy, resolveTrust: async () => undefined})).entries[0].status, 'trust-missing')
})
