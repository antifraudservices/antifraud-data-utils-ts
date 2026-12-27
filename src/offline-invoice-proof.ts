import {sha3_384} from '@noble/hashes/sha3.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {decodePortableEvidenceBytes} from './portable-evidence-bytes.js'
import {decodePostQuantumDetachedProofQr, encodePostQuantumDetachedProofQr} from './cryptography/post-quantum-detached-qr.js'
import {verifyDocumentProofSet} from './document-proof-chain.js'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from './identity-assurance/identity-evidence.js'
import {decodeInvoiceDocumentManifest, type InvoiceDocumentManifest} from './invoice-document-manifest.js'

import {
  checkOfflineSignerStatus, encodeOfflineSignerStatus, readOfflineSignerStatus,
  type OfflineSignerStatus, type OfflineSignerTrustPolicy,
} from './offline-signer-status.js'

import {
  verifyOfflineInvoiceFulfillment, maximumFulfillmentProofs, maximumFulfillmentSnapshotBytes,
  type OfflineFulfillmentEvidence, type OfflineFulfillmentFailure, type OfflineFulfillmentResult,
} from './offline-invoice-fulfillment.js'
export {encodeOfflineFulfillmentTrustSnapshot, type OfflineFulfillmentTrustSnapshot} from './offline-invoice-fulfillment.js'

const snapshotProfile = 'offline-invoice-issuer-status-v1'
const maximumProofLength = 16384
const maximumOriginalBytes = 32 * 1024 * 1024

export type OfflineInvoiceTrustSnapshot = OfflineSignerStatus
export type OfflineInvoiceTrustPolicy = OfflineSignerTrustPolicy & Readonly<{requireFulfillment?: true}>

export type OfflineInvoiceProofInput = Readonly<{
  manifestBytes?: Uint8Array
  qrParts: readonly string[]
  snapshot?: Readonly<{bytes: Uint8Array; proof: string}>
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[]
  fulfillment?: OfflineFulfillmentEvidence
}>

type InvoiceOfflineFailure =
  | 'manifest-missing' | 'manifest-invalid' | 'proof-incomplete' | 'proof-invalid'
  | 'trust-missing' | 'trust-invalid' | 'trust-stale' | 'issuer-revoked'
  | 'invoice-original-missing' | 'original-invalid'

export type OfflineInvoiceProofResult =
  | Readonly<{status: InvoiceOfflineFailure | OfflineFulfillmentFailure}>
  | Readonly<{
      status: 'verified-complete' | 'verified-originals'
      manifestVersion: string
      trustAsOf: number
      verifiedOriginals: number
      expectedOriginals: number
      fulfillment?: OfflineFulfillmentResult
    }>

export function encodeOfflineInvoiceTrustSnapshot(snapshot: OfflineInvoiceTrustSnapshot): Uint8Array {
  return encodeOfflineSignerStatus(snapshot, snapshotProfile)
}

export const maximumOfflineInvoicePackageBytes = 45 * 1024 * 1024

/** Read a local package. The result still requires a separately pinned issuer status authority. */
export function decodeOfflineInvoicePackage(packageBytes: Uint8Array): Required<Omit<OfflineInvoiceProofInput, 'fulfillment'>> & Pick<OfflineInvoiceProofInput, 'fulfillment'> {
  if (!(packageBytes instanceof Uint8Array) || !packageBytes.length || packageBytes.length > maximumOfflineInvoicePackageBytes) {
    throw new TypeError('Invalid offline invoice package size.')
  }
  const source: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(packageBytes))
  if (!source || typeof source !== 'object' || !('profile' in source)
    || (source.profile !== 'offline-invoice-package-v1' && source.profile !== 'offline-invoice-package-v2')
    || (source.profile === 'offline-invoice-package-v2'
      ? Object.keys(source).length !== 6 || !('fulfillment' in source) : Object.keys(source).length !== 5)
    || !('manifest' in source) || !('proof' in source) || !('snapshot' in source) || !('originals' in source)
    || typeof source.proof !== 'string' || !source.proof.length || source.proof.length > maximumProofLength
    || !Array.isArray(source.originals) || source.originals.length < 2 || source.originals.length > 64) {
    throw new TypeError('Invalid offline invoice package.')
  }
  if (!source.snapshot || typeof source.snapshot !== 'object' || Object.keys(source.snapshot).length !== 2
    || !('proof' in source.snapshot) || typeof source.snapshot.proof !== 'string'
    || !source.snapshot.proof.length || source.snapshot.proof.length > maximumProofLength || !('bytes' in source.snapshot)) {
    throw new TypeError('Invalid offline invoice package issuer status.')
  }

  let remainingBytes = maximumOriginalBytes
  const originals = source.originals.map((original: unknown) => {
    if (!original || typeof original !== 'object' || Object.keys(original).length !== 2
      || !('contentId' in original) || typeof original.contentId !== 'string'
      || !('bytes' in original)) throw new TypeError('Invalid packaged invoice original.')
    assertSha3_384EvidenceContentId(original.contentId)
    const bytes = decodePortableEvidenceBytes(original.bytes, remainingBytes)
    remainingBytes -= bytes.byteLength
    return {contentId: original.contentId, bytes}
  })
  return {
    manifestBytes: decodePortableEvidenceBytes(source.manifest, 65536),
    qrParts: encodePostQuantumDetachedProofQr(source.proof),
    snapshot: {bytes: decodePortableEvidenceBytes(source.snapshot.bytes, 16384), proof: source.snapshot.proof},
    originals,
    ...(source.profile === 'offline-invoice-package-v2'
      ? {fulfillment: decodeFulfillment('fulfillment' in source ? source.fulfillment : undefined)} : {}),
  }
}

function decodeFulfillment(value: unknown): OfflineFulfillmentEvidence {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== 2 || !('snapshot' in value)
    || !('proofs' in value) || !Array.isArray(value.proofs) || value.proofs.length > maximumFulfillmentProofs) {
    throw new TypeError('Invalid offline fulfillment evidence.')
  }
  const snapshot = value.snapshot
  if (!snapshot || typeof snapshot !== 'object' || Object.keys(snapshot).length !== 2 || !('bytes' in snapshot)
    || !('proof' in snapshot) || typeof snapshot.proof !== 'string' || !snapshot.proof.length || snapshot.proof.length > maximumProofLength) {
    throw new TypeError('Invalid offline fulfillment authority.')
  }
  const proofs = value.proofs.map((item: unknown) => {
    if (!item || typeof item !== 'object' || Object.keys(item).length !== 2 || !('contentId' in item)
      || typeof item.contentId !== 'string' || !('proof' in item) || typeof item.proof !== 'string'
      || !item.proof.length || item.proof.length > maximumProofLength) throw new TypeError('Invalid offline receiving proof.')
    assertSha3_384EvidenceContentId(item.contentId)
    return {contentId: item.contentId, proof: item.proof}
  })
  return {snapshot: {bytes: decodePortableEvidenceBytes(snapshot.bytes, maximumFulfillmentSnapshotBytes), proof: snapshot.proof}, proofs}
}



/** The caller supplies local originals and a scope-bound authority pinned before going offline. */
export async function verifyOfflineInvoiceProof(
  input: OfflineInvoiceProofInput,
  policy: OfflineInvoiceTrustPolicy,
  cryptography: ICryptography,
): Promise<OfflineInvoiceProofResult> {
  if (!input.manifestBytes) return {status: 'manifest-missing'}
  let decoded: ReturnType<typeof decodeInvoiceDocumentManifest>
  try {
    decoded = decodeInvoiceDocumentManifest(input.manifestBytes)
  } catch {
    return {status: 'manifest-invalid'}
  }
  const {manifest, bytes: manifestBytes} = decoded

  if (input.qrParts.length < 2) return {status: 'proof-incomplete'}
  let proof: string
  try {
    if (input.qrParts.length !== 2 || input.qrParts.some(part => typeof part !== 'string' || part.length > maximumProofLength)) {
      return {status: 'proof-invalid'}
    }
    proof = decodePostQuantumDetachedProofQr(input.qrParts)
  } catch {
    return {status: 'proof-invalid'}
  }

  const originalStatus = checkLocalOriginals(manifest, input.originals)
  if (originalStatus !== 'available') return {status: originalStatus}
  const verifiedOriginals = input.originals.length

  if (!input.snapshot) return {status: 'trust-missing'}
  const fixedPolicy = {...policy, key: {...policy.key}}
  let trusted: OfflineSignerStatus
  try {
    trusted = await readOfflineSignerStatus(input.snapshot, snapshotProfile, () => fixedPolicy.key, cryptography)
  } catch {
    return {status: 'trust-invalid'}
  }
  const trust = checkOfflineSignerStatus(trusted, fixedPolicy, manifest.issuerReference)
  if (trust !== 'active') return {status: trust === 'revoked' ? 'issuer-revoked' : trust}

  try {
    await verifyDocumentProofSet({
      policy: 'independent', manifestBytes, requiredSignerKeys: [trusted.key], detachedProofs: [proof],
    }, cryptography)
  } catch {
    return {status: 'proof-invalid'}
  }
  const version = contentId(manifestBytes)
  if (fixedPolicy.requireFulfillment && !input.fulfillment) return {status: 'fulfillment-missing'}
  const fulfillment = input.fulfillment && await verifyOfflineInvoiceFulfillment(input.fulfillment, manifest, version,
    trusted.key, input.originals, fixedPolicy, cryptography)
  if (typeof fulfillment === 'string') return {status: fulfillment}
  return {
    status: verifiedOriginals === manifest.documents.length ? 'verified-complete' : 'verified-originals',
    manifestVersion: version, trustAsOf: trusted.issuedAt,
    verifiedOriginals, expectedOriginals: manifest.documents.length, ...(fulfillment ? {fulfillment} : {}),
  }
}

function checkLocalOriginals(
  manifest: InvoiceDocumentManifest, originals: OfflineInvoiceProofInput['originals'],
): 'available' | 'invoice-original-missing' | 'original-invalid' {
  if (originals.length > manifest.documents.length) return 'original-invalid'
  const remaining = new Map(manifest.documents.map(document => [document.contentId, document.role]))
  let hasInvoice = false
  let total = 0
  for (const original of originals) {
    const role = remaining.get(original.contentId)
    if (!role || !(original.bytes instanceof Uint8Array) || !original.bytes.byteLength) return 'original-invalid'
    total += original.bytes.byteLength
    if (total > maximumOriginalBytes || contentId(original.bytes) !== original.contentId) return 'original-invalid'
    hasInvoice ||= role === 'invoice-pdf' || role === 'invoice-ubl'
    remaining.delete(original.contentId)
  }
  return hasInvoice ? 'available' : 'invoice-original-missing'
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(sha3_384(bytes))
}
