import {sha3_384} from '@noble/hashes/sha3.js'
import canonicalizeModule from 'canonicalize'
import {decodeProtectedHeader} from 'jose'
import {Content} from './cryptography/content.js'
import {decodePortableEvidenceBytes} from './portable-evidence-bytes.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {decodePostQuantumDetachedProofQr} from './cryptography/post-quantum-detached-qr.js'
import {verifyDocumentProofSet} from './document-proof-chain.js'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from './identity-assurance/identity-evidence.js'
import {
  checkOfflineSignerStatus, encodeOfflineSignerStatus, readOfflineSignerStatus,
  type OfflineSignerStatus, type OfflineSignerTrustPolicy, type SignedOfflineSignerStatus,
} from './offline-signer-status.js'

const canonicalize = canonicalizeModule as unknown as (value: unknown) => string
const manifestProfile = 'signed-agreement-manifest-v1'
const statusProfile = 'offline-agreement-signer-status-v1'
const encoder = new TextEncoder()
const reference = /^[^\s\p{Cc}]{1,256}$/u
const maximumSigners = 16
const maximumOriginalBytes = 32 * 1024 * 1024
const maximumEnvelopeBytes = 16384
const packageProfile = 'offline-agreement-package-v1'
export const maximumOfflineAgreementPackageBytes = 45 * 1024 * 1024

export type AgreementManifest = Readonly<{
  agreementReference: string
  documentContentId: string
  signing: 'independent' | 'ordered'
  requiredSigners: readonly string[]
}>

export type OfflineAgreementPolicy = Readonly<{
  agreementReference: string
  manifestVersion: string
  signing: AgreementManifest['signing']
  now: number
  requiredSigners: readonly Readonly<{reference: string; trust: Omit<OfflineSignerTrustPolicy, 'now'>}>[]
}>

export type OfflineAgreementInput = Readonly<{
  manifestBytes: Uint8Array
  original: Uint8Array
  signerStatus: readonly SignedOfflineSignerStatus[]
  qrSets: readonly (readonly string[])[]
}>

type AgreementResult = Readonly<{
  status: 'manifest-invalid' | 'agreement-policy-mismatch' | 'original-invalid' | 'proof-incomplete'
    | 'proof-invalid' | 'trust-missing' | 'trust-invalid'
}> | Readonly<{
  status: 'trust-stale' | 'signer-revoked'
  signerReference: string
}> | Readonly<{
  status: 'verified'
  manifestVersion: string
  documentContentId: string
  signing: AgreementManifest['signing']
  verifiedSigners: readonly string[]
  trustAsOf: number
}>

export function encodeAgreementManifest(manifest: AgreementManifest): Uint8Array {
  const {agreementReference, documentContentId, requiredSigners, signing} = manifest
  if (Object.keys(manifest).length !== 4 || typeof agreementReference !== 'string' || !reference.test(agreementReference)
    || typeof documentContentId !== 'string' || !validSigningPolicy(requiredSigners, signing)) {
    throw new TypeError('Invalid agreement manifest.')
  }
  assertSha3_384EvidenceContentId(documentContentId)
  return encoder.encode(canonicalize({profile: manifestProfile, agreementReference, documentContentId, signing, requiredSigners}))
}

export function decodeAgreementManifest(input: Uint8Array): Readonly<{manifest: AgreementManifest; bytes: Uint8Array}> {
  if (!(input instanceof Uint8Array) || !input.length || input.length > 16384) throw new TypeError('Invalid agreement manifest.')
  const bytes = new Uint8Array(input)
  const {profile, ...manifest} = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes))
  const canonical = encodeAgreementManifest(manifest)
  if (profile !== manifestProfile || canonical.length !== bytes.length || !canonical.every((byte, i) => byte === bytes[i])) {
    throw new TypeError('Invalid agreement manifest encoding.')
  }
  return {manifest, bytes}
}

export function encodeOfflineAgreementSignerStatus(snapshot: OfflineSignerStatus): Uint8Array {
  return encodeOfflineSignerStatus(snapshot, statusProfile)
}

/** Serialize the evidence only. The expected version and trust authorities travel through a separate channel. */
export function encodeOfflineAgreementPackage(input: OfflineAgreementInput): Uint8Array {
  validatePackageEvidence(input)
  return encoder.encode(JSON.stringify({
    profile: packageProfile,
    manifest: encodeBytes(input.manifestBytes),
    original: encodeBytes(input.original),
    signerStatus: input.signerStatus.map(({bytes, proof}) => ({bytes: encodeBytes(bytes), proof})),
    qrSets: input.qrSets,
  }))
}

/** Decode an untrusted file. Its contents require verifyOfflineAgreementProof with independently provisioned trust. */
export function decodeOfflineAgreementPackage(bytes: Uint8Array): OfflineAgreementInput {
  if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > maximumOfflineAgreementPackageBytes) {
    throw new TypeError('Invalid offline agreement package size.')
  }
  const value: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes))
  if (!value || typeof value !== 'object' || Object.keys(value).length !== 5
    || !('profile' in value) || value.profile !== packageProfile || !('manifest' in value) || !('original' in value)
    || !('signerStatus' in value) || !Array.isArray(value.signerStatus) || value.signerStatus.length > maximumSigners
    || !('qrSets' in value) || !Array.isArray(value.qrSets)) throw new TypeError('Invalid offline agreement package.')
  const signerStatus = value.signerStatus.map((entry: unknown) => {
    if (!entry || typeof entry !== 'object' || Object.keys(entry).length !== 2 || !('bytes' in entry)
      || !('proof' in entry) || typeof entry.proof !== 'string') throw new TypeError('Invalid signer status envelope.')
    return {bytes: decodePortableEvidenceBytes(entry.bytes, maximumEnvelopeBytes), proof: entry.proof}
  })
  const input = {
    manifestBytes: decodePortableEvidenceBytes(value.manifest, maximumEnvelopeBytes),
    original: decodePortableEvidenceBytes(value.original, maximumOriginalBytes),
    signerStatus,
    qrSets: value.qrSets,
  }
  validatePackageEvidence(input)
  return input
}

function validatePackageEvidence(input: OfflineAgreementInput): void {
  const {manifest} = decodeAgreementManifest(input.manifestBytes)
  const count = manifest.requiredSigners.length
  if (!(input.original instanceof Uint8Array) || !input.original.length || input.original.length > maximumOriginalBytes
    || !Array.isArray(input.signerStatus) || input.signerStatus.length !== count
    || !Array.isArray(input.qrSets) || input.qrSets.length !== count
    || input.signerStatus.some(status => !status || !(status.bytes instanceof Uint8Array)
      || !status.bytes.length || status.bytes.length > maximumEnvelopeBytes
      || typeof status.proof !== 'string' || !status.proof.length || status.proof.length > maximumEnvelopeBytes)
    || input.qrSets.some(parts => !Array.isArray(parts) || parts.length !== 2
      || parts.some(part => typeof part !== 'string' || !part.length || part.length > maximumEnvelopeBytes))) {
    throw new TypeError('Invalid offline agreement evidence.')
  }
}

function encodeBytes(bytes: Uint8Array): string {
  const raw = Content.bytesToRawBase64UrlSafe(bytes).replaceAll('-', '+').replaceAll('_', '/')
  return raw.padEnd(Math.ceil(raw.length / 4) * 4, '=')
}

/** The expected version and signer policies come from the saved agreement workflow, never the proof envelope. */
export async function verifyOfflineAgreementProof(
  input: OfflineAgreementInput,
  policy: OfflineAgreementPolicy,
  cryptography: ICryptography,
): Promise<AgreementResult> {
  let decoded: ReturnType<typeof decodeAgreementManifest>
  try {
    decoded = decodeAgreementManifest(input.manifestBytes)
  } catch {
    return {status: 'manifest-invalid'}
  }
  const {manifest, bytes} = decoded
  const manifestVersion = contentId(bytes)
  if (policy.agreementReference !== manifest.agreementReference || policy.manifestVersion !== manifestVersion
    || policy.signing !== manifest.signing || policy.requiredSigners.length !== manifest.requiredSigners.length) {
    return {status: 'agreement-policy-mismatch'}
  }
  const expected = policy.requiredSigners.map(signer => signer.reference)
  if (!validSigningPolicy(expected, policy.signing) || (policy.signing === 'ordered'
    ? !expected.every((signer, index) => manifest.requiredSigners[index] === signer)
    : !expected.every(signer => manifest.requiredSigners.includes(signer)))) return {status: 'agreement-policy-mismatch'}

  if (!(input.original instanceof Uint8Array) || !input.original.length || input.original.length > maximumOriginalBytes
    || contentId(input.original) !== manifest.documentContentId) return {status: 'original-invalid'}
  if (input.qrSets.length < expected.length) return {status: 'proof-incomplete'}
  if (input.qrSets.length !== expected.length) return {status: 'proof-invalid'}
  const proofByKey = new Map<string, string>()
  try {
    for (const parts of input.qrSets) {
      if (parts.length < 2) return {status: 'proof-incomplete'}
      if (parts.length !== 2 || parts.some(part => typeof part !== 'string' || part.length > 16384)) return {status: 'proof-invalid'}
      const proof = decodePostQuantumDetachedProofQr(parts)
      const {kid} = decodeProtectedHeader(proof)
      if (!kid || proofByKey.has(kid)) return {status: 'proof-invalid'}
      proofByKey.set(kid, proof)
    }
  } catch {
    return {status: 'proof-invalid'}
  }

  if (input.signerStatus.length < expected.length) return {status: 'trust-missing'}
  if (input.signerStatus.length !== expected.length) return {status: 'trust-invalid'}
  const {now} = policy
  const trustBySigner = new Map(policy.requiredSigners.map(({reference, trust}) =>
    [reference, {...trust, key: {...trust.key}, now}]))
  const statusBySigner = new Map<string, OfflineSignerStatus>()
  for (const envelope of input.signerStatus) {
    try {
      const status = await readOfflineSignerStatus(envelope, statusProfile, signer => trustBySigner.get(signer)?.key, cryptography)
      const signerReference = status.issuerReference
      const trust = trustBySigner.get(signerReference)
      if (!trust || statusBySigner.has(signerReference)) return {status: 'trust-invalid'}
      const state = checkOfflineSignerStatus(status, trust, signerReference)
      if (state === 'trust-invalid') return {status: state}
      if (state === 'trust-stale') return {status: state, signerReference}
      if (state === 'revoked') return {status: 'signer-revoked', signerReference}
      statusBySigner.set(signerReference, status)
    } catch {
      return {status: 'trust-invalid'}
    }
  }
  const statuses = expected.map(signer => statusBySigner.get(signer)!)
  const proofs = statuses.map(status => proofByKey.get(status.key.kid))
  if (proofs.some(proof => !proof)) return {status: 'proof-invalid'}
  try {
    await verifyDocumentProofSet({
      policy: manifest.signing, manifestBytes: bytes, requiredSignerKeys: statuses.map(status => status.key),
      detachedProofs: proofs.filter(proof => proof !== undefined),
    }, cryptography)
  } catch {
    return {status: 'proof-invalid'}
  }
  return {status: 'verified', manifestVersion, documentContentId: manifest.documentContentId, signing: manifest.signing,
    verifiedSigners: expected, trustAsOf: Math.min(...statuses.map(status => status.issuedAt))}
}

function validSigningPolicy(signers: readonly string[], signing: AgreementManifest['signing']): boolean {
  return (signing === 'ordered' || signing === 'independent') && Array.isArray(signers)
    && signers.length >= 2 && signers.length <= maximumSigners && new Set(signers).size === signers.length
    && signers.every(signer => typeof signer === 'string' && reference.test(signer))
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(sha3_384(bytes))
}
