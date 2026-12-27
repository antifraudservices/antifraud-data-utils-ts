// Flow contract: the issuer signs the exact invoice version with references to both representations and fulfillment originals. The verifier has a trusted organization key and denies a substituted file, missing evidence, changed link or wrong issuer.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {CryptographyService} from '../dist/cryptography/index.js'
import {buildSha3_384EvidenceContentIdFromDigest} from '../dist/identity-assurance/index.js'
import {encodeInvoiceDocumentManifest, verifyInvoiceDocumentManifest} from '../dist/invoice-document-manifest.js'

const crypto = new CryptographyService({
  async getRandomBytes(count) { return randomBytes(count) },
  async digestString(value, algorithm) { return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex') },
  randomUUID,
})
const originals = ['original structured invoice', 'original rendered invoice', 'shipment record', 'receipt record'].map(value => Buffer.from(value))
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const documents = [
  ['invoice-ubl', 'BILL-014', 'application/xml'],
  ['invoice-pdf', 'BILL-014', 'application/pdf'],
  ['despatch', 'SHIP-014', 'application/pdf'],
  ['receipt', 'RECEIPT-014', 'application/pdf'],
].map(([role, documentReference, mediaType], index) => ({role, documentReference, mediaType, contentId: cid(originals[index])}))
const input = {issuerReference: 'urn:example:farm-supplier', invoiceReference: 'BILL-014', documents}
const {publicJWKey, secretKeyBytes} = await crypto.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
const issuerKey = {...publicJWKey, kid: 'urn:example:farm-supplier:pq-key'}
const sign = async bytes => {
  const h = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: issuerKey.kid, b64: false, crit: ['b64']})).toString('base64url')
  const result = await crypto.signBytes(Buffer.concat([Buffer.from(h + '.'), bytes]), secretKeyBytes, 'ML-DSA-65')
  return h + '..' + Buffer.from(result).toString('base64url')
}

test('accepts the organization proof for both representations and governed fulfillment links', async () => {
  const bytes = encodeInvoiceDocumentManifest(input)
  const proof = await sign(bytes)
  const verified = await verifyInvoiceDocumentManifest({
    manifestBytes: bytes, proof, trustedIssuer: {reference: input.issuerReference, key: issuerKey},
    originals: originals.map((bytes, index) => ({contentId: documents[index].contentId, bytes})),
  }, crypto)
  assert.equal(verified.versionId, cid(bytes))
  assert.deepEqual(verified.manifest.documents, documents)
  assert.equal(verified.manifest.invoiceReference, 'BILL-014')
})

test('fails closed for missing or altered originals, tampered links and untrusted issuer identities', async () => {
  const manifestBytes = encodeInvoiceDocumentManifest(input)
  const proof = await sign(manifestBytes)
  const request = {
    manifestBytes, proof, trustedIssuer: {reference: input.issuerReference, key: issuerKey},
    originals: originals.map((bytes, index) => ({contentId: documents[index].contentId, bytes})),
  }
  const modified = documents.with(3, {...documents[3], documentReference: 'UNRELATED-RECEIPT'})
  for (const changed of [
    {manifestBytes: encodeInvoiceDocumentManifest({...input, documents: modified})},
    {manifestBytes: Buffer.concat([manifestBytes, Buffer.from(' ')])},
    {originals: request.originals.slice(0, 3)},
    {originals: request.originals.with(1, {...request.originals[1], bytes: originals[0]})},
    {trustedIssuer: {...request.trustedIssuer, reference: 'urn:example:other-supplier'}},
    {trustedIssuer: {...request.trustedIssuer, key: {...issuerKey, kid: 'different-key'}}},
  ]) await assert.rejects(verifyInvoiceDocumentManifest({...request, ...changed}, crypto))
  assert.throws(() => encodeInvoiceDocumentManifest({...input, documents: [...documents, documents[2]]}))
  assert.throws(() => encodeInvoiceDocumentManifest({...input, documents: documents.slice(1)}))
  assert.throws(() => encodeInvoiceDocumentManifest({...input, documents: documents.with(1, {...documents[1], documentReference: 'OTHER'})}))
})
