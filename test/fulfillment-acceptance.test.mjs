// Flow contract: an enrolled receiver signs the exact delivery or service acceptance original. The supplier's invoice may link it later. A different signer, counterparty, role, reference or file cannot stand in for the receiver's acceptance.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import * as data from '../dist/index.js'

const crypto = new CryptographyService({
  async getRandomBytes(count) { return randomBytes(count) },
  async digestString(value, algorithm) { return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex') },
  randomUUID,
})
const receiverReference = 'urn:example:receiver'
const supplierReference = 'urn:example:supplier'
const keyPair = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
const otherPair = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
const key = {...keyPair.publicJWKey, kid: 'receiver-acceptance'}
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

async function sign(bytes, pair = keyPair) {
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: key.kid, b64: false, crit: ['b64']})).toString('base64url')
  const signature = await crypto.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]), pair.secretKeyBytes, 'ML-DSA-65')
  return header + '..' + Buffer.from(signature).toString('base64url')
}

for (const role of ['receipt', 'service-acceptance']) {
  test('verifies recipient acceptance of the exact ' + role, async () => {
    const original = Buffer.from('%PDF-1.4\nOriginal ' + role + '\n%%EOF')
    const subject = {role, documentReference: 'ORDER-129-ACCEPTED', contentId: cid(original)}
    const expected = {supplierReference, receiverReference, ...subject}
    const payload = data.encodeFulfillmentAcceptance(expected)
    const proof = await sign(payload)
    const request = {supplierReference, document: {...subject, mediaType: 'application/pdf'},
      original, proof, trustedReceiver: {reference: receiverReference, key}}
    await data.verifyFulfillmentAcceptance(request, crypto)
    for (const change of [
      {supplierReference: 'urn:example:other-supplier'},
      {trustedReceiver: {...request.trustedReceiver, reference: 'urn:example:other-receiver'}},
      {trustedReceiver: {...request.trustedReceiver, key: {...otherPair.publicJWKey, kid: key.kid}}},
      {document: {...request.document, role: role === 'receipt' ? 'service-acceptance' : 'receipt'}},
      {document: {...request.document, role: 'despatch'}},
      {document: {...request.document, documentReference: 'DIFFERENT-ORDER'}},
      {original: Buffer.from('other PDF')},
      {proof: await sign(payload, otherPair)},
    ]) await assert.rejects(data.verifyFulfillmentAcceptance({...request, ...change}, crypto))
    assert.throws(() => data.encodeFulfillmentAcceptance({...expected, receiverReference: supplierReference}))
    assert.throws(() => data.encodeFulfillmentAcceptance({...expected, role: 'invoice-pdf'}))
    assert.throws(() => data.encodeFulfillmentAcceptance({...expected, approved: true}))
  })
}
