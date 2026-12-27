import {sha3_384} from '@noble/hashes/sha3.js'
import canonicalizeModule from 'canonicalize'
import {decodeProtectedHeader} from 'jose'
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

  if (!(input.original instanceof Uint8Array) || !input.original.length || input.original.length > 32 * 1024 * 1024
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
