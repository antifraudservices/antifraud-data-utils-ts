import canonicalizeModule from 'canonicalize'
import {decodeProtectedHeader} from 'jose'
import {verifyPinnedDetachedJws, type PinnedVerificationKey} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {decodePostQuantumDetachedProofQr} from './cryptography/post-quantum-detached-qr.js'
import {verifyFulfillmentAcceptance} from './fulfillment-acceptance.js'
import {assertSha3_384EvidenceContentId} from './identity-assurance/identity-evidence.js'
import type {InvoiceDocumentManifest} from './invoice-document-manifest.js'
import {computeRfc7638JwkThumbprint} from './jwk-thumbprints.js'
import {
  checkOfflineTrustWindow, readOfflineStatusKey, type OfflineSignerStatus,
  type OfflineSignerTrustPolicy, type SignedOfflineSignerStatus,
} from './offline-signer-status.js'

const canonicalize = canonicalizeModule as unknown as (input: unknown) => string
const profile = 'offline-invoice-fulfillment-trust-v1'
const scopeShape = /^[^\s\p{Cc}]{1,256}$/u
const receiverShape = /^[^\p{Cc}\p{Cs}]{1,180}$/u
export const maximumFulfillmentSnapshotBytes = 512 * 1024
export const maximumFulfillmentProofs = 62

type Requirement = Readonly<{contentId: string; receiverReference: string; key: OfflineSignerStatus['key']}>
export type OfflineFulfillmentTrustSnapshot = Pick<OfflineSignerStatus, 'scope' | 'revision' | 'issuedAt' | 'validUntil'> &
  Readonly<{manifestVersion: string; requirements: readonly Requirement[]}>

export type OfflineFulfillmentEvidence = Readonly<{
  snapshot: SignedOfflineSignerStatus
  proofs: readonly (Readonly<{contentId: string}> &
    (Readonly<{proof: string}> | Readonly<{qrParts: readonly string[]}>))[]
}>

export type OfflineFulfillmentResult = Readonly<{verifiedOriginals: number; trustAsOf: number; validUntil: number}>
export type OfflineFulfillmentFailure = 'fulfillment-missing' | 'fulfillment-invalid' | 'fulfillment-trust-invalid' | 'fulfillment-trust-stale'

export function encodeOfflineFulfillmentTrustSnapshot(snapshot: OfflineFulfillmentTrustSnapshot): Uint8Array {
  return new TextEncoder().encode(canonicalize({profile, ...validateSnapshot(snapshot)}))
}

export async function verifyOfflineInvoiceFulfillment(
  evidence: OfflineFulfillmentEvidence,
  invoice: InvoiceDocumentManifest,
  manifestVersion: string,
  supplierKey: PinnedVerificationKey,
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[],
  policy: OfflineSignerTrustPolicy,
  cryptography: ICryptography,
): Promise<OfflineFulfillmentResult | OfflineFulfillmentFailure> {
  let trust: OfflineFulfillmentTrustSnapshot
  try {
    const {bytes, proof} = evidence.snapshot
    if (!(bytes instanceof Uint8Array) || bytes.length > maximumFulfillmentSnapshotBytes
      || typeof proof !== 'string' || proof.length > 16384) throw new Error('Invalid fulfillment authority envelope.')
    const fixed = new Uint8Array(bytes)
    const payload = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(fixed)
    const {profile: kind, ...claims} = JSON.parse(payload)
    if (kind !== profile) throw new Error('Invalid fulfillment trust profile.')
    trust = validateSnapshot(claims)
    if (payload !== canonicalize({profile, ...trust}) || trust.manifestVersion !== manifestVersion || !policy.key.kid
      || decodeProtectedHeader(proof).kid !== policy.key.kid) {
      throw new Error('The fulfillment policy does not match the invoice.')
    }
    await verifyPinnedDetachedJws(fixed, proof, policy.key, cryptography)
  } catch {
    return 'fulfillment-trust-invalid'
  }

  const window = checkOfflineTrustWindow(trust, policy)
  if (window) return window === 'trust-stale' ? 'fulfillment-trust-stale' : 'fulfillment-trust-invalid'
  if (!Array.isArray(evidence.proofs) || evidence.proofs.length !== trust.requirements.length) return 'fulfillment-invalid'
  try {
    const signatures = new Map(evidence.proofs.map(item => [item.contentId, item]))
    for (const required of trust.requirements) {
      const {contentId, receiverReference, key} = required
      const original = originals.find(value => value.contentId === contentId)
      const document = invoice.documents.find(value => value.contentId === contentId)
      const signature = signatures.get(contentId)
      if (!signature || !original || !document || computeRfc7638JwkThumbprint(key) === computeRfc7638JwkThumbprint(supplierKey)) {
        return 'fulfillment-invalid'
      }
      await verifyFulfillmentAcceptance({
        supplierReference: invoice.issuerReference, document, original: original.bytes,
        proof: 'qrParts' in signature ? decodePostQuantumDetachedProofQr(signature.qrParts) : signature.proof,
        trustedReceiver: {reference: receiverReference, key},
      }, cryptography)
    }
  } catch {
    return 'fulfillment-invalid'
  }
  return {verifiedOriginals: trust.requirements.length, trustAsOf: trust.issuedAt, validUntil: trust.validUntil}
}

function validateSnapshot(value: OfflineFulfillmentTrustSnapshot): OfflineFulfillmentTrustSnapshot {
  const {scope, revision, issuedAt, validUntil, manifestVersion, requirements} = value
  if (Object.keys(value).length !== 6 || typeof scope !== 'string' || !scopeShape.test(scope)
    || !Number.isSafeInteger(revision) || revision < 1 || !Number.isSafeInteger(issuedAt) || issuedAt < 0
    || !Number.isSafeInteger(validUntil) || validUntil <= issuedAt
    || typeof manifestVersion !== 'string' || manifestVersion.length > 80
    || !Array.isArray(requirements) || requirements.length > maximumFulfillmentProofs) throw new TypeError('Invalid offline fulfillment policy.')
  assertSha3_384EvidenceContentId(manifestVersion)
  const seen = new Set<string>()
  const records = requirements.map((item: Requirement) => {
    const {contentId, receiverReference, key} = item
    if (Object.keys(item).length !== 3 || typeof contentId !== 'string' || contentId.length > 80 || seen.has(contentId)
      || typeof receiverReference !== 'string' || receiverReference.trim() !== receiverReference || !receiverShape.test(receiverReference)) {
      throw new TypeError('Invalid offline receiving party requirement.')
    }
    assertSha3_384EvidenceContentId(contentId)
    seen.add(contentId)
    return {contentId, receiverReference, key: readOfflineStatusKey(key)}
  })
  return {scope, revision, issuedAt, validUntil, manifestVersion, requirements: records}
}
