// Flow contract: each past or ongoing employment period is signed by its own employer.
// The verifier opens only the chosen versions for the expected holder and discloses the
// employer and dates after authenticating both QR parts and the version's status.
// An imported package preserves exact signed bytes and cannot add its own trust policy.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService, encodePostQuantumDetachedProofQr} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import * as history from '../dist/index.js'

const crypto = new CryptographyService({
  async getRandomBytes(count) {return randomBytes(count)},
  async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})
const digest = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const now = Date.parse('2027-01-02T12:00:00Z')
const holder = 'urn:example:registered-holder'
const scope = 'urn:example:employment-trust'
const facts = {subjectReference: holder, relationshipReference: 'urn:example:employer-a-relationship',
  issuerReference: 'urn:example:employer-a', startDate: '2024-02-29', endDate: '2025-01-01',
  observedOn: '2027-01-02', roleName: 'Records specialist'}

async function signer(kid, t) {
  const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  t.after(() => secretKeyBytes.fill(0))
  return {key: {...publicJWKey, kid}, async sign(bytes) {
    const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid, b64: false, crit: ['b64']})).toString('base64url')
    const proof = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]), secretKeyBytes, 'ML-DSA-65')
    return header + '..' + Buffer.from(proof).toString('base64url')
  }}
}

test('encodes the exact dated employer assertion and rejects unapproved fields', () => {
  const encoded = history.encodeEmploymentAttestation(facts)
  const parsed = JSON.parse(Buffer.from(encoded).toString())
  assert.deepEqual(parsed, {profile: 'employment-attestation-v1', ...facts})
  for (const change of [{startDate: '2023-02-29'}, {endDate: '2028-01-01'}, {endDate: '2020-02-29'},
    {startDate: '2028-02-29', endDate: undefined}, {startDate: '2024-2-29'},
    {roleName: 'manager\n'}, {salary: 60000}, {identityDocument: 'example'}, {activePermissions: ['clinical']}]) {
    assert.throws(() => history.encodeEmploymentAttestation({...facts, ...change}), TypeError)
  }
})

test('verifies two employers while refusing cross-holder, tampered, revoked or incomplete selections', async t => {
  const [authority, firstIssuer, secondIssuer] = await Promise.all(['status-key', 'first-employer', 'second-employer'].map(kid => signer(kid, t)))
  const trust = {key: authority.key, scope, now, maxAgeMs: 1000, minimumRevision: 2}
  async function prepare(claim, issuer) {
    const attestation = history.encodeEmploymentAttestation(claim)
    const version = digest(attestation)
    const qrParts = encodePostQuantumDetachedProofQr(await issuer.sign(attestation)).toReversed()
    async function status(changes = {}, forVersion = version) {
      const bytes = history.encodeEmploymentAttestationStatus(forVersion, {scope, issuerReference: claim.issuerReference,
        key: issuer.key, status: 'active', issuedAt: now - 20, validUntil: now + 1000, revision: 2, ...changes})
      return {bytes, proof: await authority.sign(bytes)}
    }
    return {attestation, qrParts, version, snapshot: await status(), status}
  }
  const first = await prepare(facts, firstIssuer)
  const currentFacts = {...facts, endDate: undefined, issuerReference: 'urn:example:employer-b',
    relationshipReference: 'urn:example:employer-b-relationship', startDate: '2026-03-01'}
  const second = await prepare(currentFacts, secondIssuer)
  const annex = Buffer.from('%PDF-1.7\nsynthetic annex fixture')
  const packageFields = {version: first.version, attestation: Buffer.from(first.attestation).toString('base64'),
    qrParts: first.qrParts, snapshot: {bytes: Buffer.from(first.snapshot.bytes).toString('base64'), proof: first.snapshot.proof},
    annex: annex.toString('base64')}
  const read = (fields = packageFields) => history.decodeOfflineEmploymentEvidencePackage(Buffer.from(JSON.stringify(fields)))
  const imported = read()
  assert.equal(imported.version, first.version)
  assert.deepEqual(Buffer.from(imported.evidence.attestation), Buffer.from(first.attestation))
  assert.deepEqual(Buffer.from(imported.printableAnnex), annex)
  for (const invalid of [
    {...packageFields, version: second.version},
    {...packageFields, qrParts: first.qrParts.slice(0, 1)},
    {...packageFields, snapshot: {...packageFields.snapshot, proof: ''}},
    {...packageFields, annex: Buffer.from('not a PDF').toString('base64')},
    {...packageFields, issuers: {self: {}}},
  ]) assert.throws(() => read(invalid), TypeError)
  assert.throws(() => history.decodeOfflineEmploymentEvidencePackage(new Uint8Array(2 * 1024 * 1024 + 1)), TypeError)
  const invalidStatus = await second.status({issuedAt: now - 13 * 60 * 60 * 1000})
  const impostorStatus = {...second.snapshot, proof: await secondIssuer.sign(second.snapshot.bytes)}
  const policy = {subjectReference: holder, selectedVersions: [first.version, second.version],
    resolveTrust: async (issuer, version) => (issuer === facts.issuerReference && version === first.version)
      || (issuer === currentFacts.issuerReference && version === second.version) ? trust : undefined}
  const run = (sources = [second, first], options = policy) => history.verifyEmploymentHistory(sources, options, crypto)
  assert.deepEqual(await run(), {status: 'verified', entries: [
    {version: first.version, status: 'verified', issuerReference: facts.issuerReference, startDate: facts.startDate,
      endDate: facts.endDate, observedOn: facts.observedOn, trustAsOf: now - 20},
    {version: second.version, status: 'verified', issuerReference: currentFacts.issuerReference, startDate: currentFacts.startDate,
      observedOn: currentFacts.observedOn, trustAsOf: now - 20},
  ]})
  assert.deepEqual(await run([imported.evidence, second]), await run())
  assert.deepEqual(await run([first, second], {...policy, subjectReference: 'urn:example:someone-else'}), {status: 'selection-mismatch'})
  assert.deepEqual(await run([first, first]), {status: 'selection-mismatch'})
  assert.deepEqual(await run([first, {...second, attestation: Buffer.from(Buffer.from(second.attestation).toString() + '\n')}]), {status: 'selection-invalid'})
  const changed = {...first, attestation: history.encodeEmploymentAttestation({...facts, endDate: '2025-01-02'})}
  assert.deepEqual(await run([changed, second]), {status: 'selection-mismatch'})
  const correction = await prepare({...facts, endDate: '2025-01-02'}, firstIssuer)
  const correctedPolicy = {...policy, selectedVersions: [first.version, correction.version],
    resolveTrust: async () => trust}
  assert.deepEqual(await run([first, correction], correctedPolicy), {status: 'selection-mismatch'})
  const corrected = await run([correction, second], {...correctedPolicy, selectedVersions: [correction.version, second.version]})
  assert.equal(corrected.status, 'verified')
  assert.equal(corrected.entries[0].endDate, '2025-01-02')
  const withheld = await run([first])
  assert.equal(withheld.status, 'incomplete')
  assert.deepEqual(withheld.entries[1], {version: second.version, status: 'credential-missing'})
  for (const [evidence, status] of [
    [{...second, qrParts: first.qrParts}, 'proof-invalid'],
    [{...second, qrParts: second.qrParts.slice(0, 1)}, 'proof-invalid'],
    [{...second, snapshot: undefined}, 'trust-missing'],
    [{...second, snapshot: await second.status({status: 'revoked'})}, 'credential-revoked'],
    [{...second, snapshot: await second.status({revision: 1})}, 'trust-stale'],
    [{...second, snapshot: await second.status({}, first.version)}, 'trust-invalid'],
    [{...second, snapshot: await second.status({issuerReference: facts.issuerReference})}, 'trust-invalid'],
    [{...second, snapshot: impostorStatus}, 'trust-invalid'],
    [{...second, snapshot: invalidStatus}, 'trust-stale'],
  ]) {
    const result = await run([first, evidence])
    assert.equal(result.status, 'incomplete')
    assert.deepEqual(result.entries[1], {version: second.version, status})
  }
})
