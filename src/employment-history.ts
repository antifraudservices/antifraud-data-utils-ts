import {sha3_384} from '@noble/hashes/sha3.js'
import canonicalizeModule from 'canonicalize'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {decodePostQuantumDetachedProofQr} from './cryptography/post-quantum-detached-qr.js'
import {verifyDocumentProofSet} from './document-proof-chain.js'
import {decodePortableEvidenceBytes} from './portable-evidence-bytes.js'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from './identity-assurance/identity-evidence.js'
import {
  checkOfflineSignerStatus, encodeOfflineSignerStatus, readOfflineSignerStatus,
  type OfflineSignerStatus, type OfflineSignerTrustPolicy, type SignedOfflineSignerStatus,
} from './offline-signer-status.js'

const canonicalize = canonicalizeModule as unknown as (value: unknown) => string
const encoder = new TextEncoder()
const profile = 'employment-attestation-v1'
const statusProfile = 'employment-attestation-status-v1'
const maxEntries = 16
const required = ['issuerReference', 'subjectReference', 'relationshipReference', 'startDate', 'observedOn']
const reference = /^[^\s\p{Cc}]{1,256}$/u

export type EmploymentAttestation = Readonly<{
  issuerReference: string
  subjectReference: string
  relationshipReference: string
  startDate: string
  endDate?: string
  observedOn: string
  roleName?: string
}>

export type EmploymentEvidence = Readonly<{
  attestation: Uint8Array
  qrParts: readonly string[]
  snapshot?: SignedOfflineSignerStatus
}>

export type EmploymentHistoryPolicy = Readonly<{
  subjectReference: string
  selectedVersions: readonly string[]
  resolveTrust(issuerReference: string, version: string): Promise<OfflineSignerTrustPolicy | undefined>
}>

type EntryFailure = 'credential-missing' | 'proof-invalid' | 'trust-missing' | 'trust-invalid' | 'trust-stale' | 'credential-revoked'
type EmploymentHistoryEntry = Readonly<{version: string}> & (
  | Readonly<{status: EntryFailure}>
  | Pick<EmploymentAttestation, 'issuerReference' | 'startDate' | 'endDate' | 'observedOn'>
    & Readonly<{status: 'verified'; trustAsOf: number}>
)
export type EmploymentHistoryResult =
  | Readonly<{status: 'selection-invalid' | 'selection-mismatch'}>
  | Readonly<{status: 'verified' | 'incomplete'; entries: readonly EmploymentHistoryEntry[]}>

export const maximumOfflineEmploymentEvidencePackageBytes = 2 * 1024 * 1024

/** Read an untrusted downloaded package. Verify evidence against independently held trust before using it. */
export function decodeOfflineEmploymentEvidencePackage(input: Uint8Array): Readonly<{
  version: string
  evidence: Required<EmploymentEvidence>
  printableAnnex: Uint8Array
}> {
  if (!(input instanceof Uint8Array) || !input.length || input.length > maximumOfflineEmploymentEvidencePackageBytes) {
    throw new TypeError('Invalid offline employment evidence package size.')
  }
  const value: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(input))
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 5
    || !('version' in value) || typeof value.version !== 'string' || !('attestation' in value)
    || !('snapshot' in value) || !('annex' in value) || !('qrParts' in value)
    || !Array.isArray(value.qrParts) || value.qrParts.length !== 2
    || value.qrParts.some(part => typeof part !== 'string' || !part.length || part.length > 16384)) {
    throw new TypeError('Invalid offline employment evidence package.')
  }
  const {version, qrParts, snapshot} = value
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot) || Object.keys(snapshot).length !== 2
    || !('bytes' in snapshot) || !('proof' in snapshot)
    || typeof snapshot.proof !== 'string' || !snapshot.proof.length || snapshot.proof.length > 16384) {
    throw new TypeError('Invalid portable employment status evidence.')
  }
  const {bytes: attestation} = decodeAttestation(decodePortableEvidenceBytes(value.attestation, 4096))
  if (version !== contentId(attestation)) throw new TypeError('Employment package version does not match the attestation.')
  const printableAnnex = decodePortableEvidenceBytes(value.annex, maximumOfflineEmploymentEvidencePackageBytes)
  if (new TextDecoder().decode(printableAnnex.subarray(0, 5)) !== '%PDF-') {
    throw new TypeError('Invalid portable employment annex.')
  }
  return {version, printableAnnex, evidence: {
    attestation, qrParts,
    snapshot: {bytes: decodePortableEvidenceBytes(snapshot.bytes, 16384), proof: snapshot.proof},
  }}
}

/** The dates describe the employer's observation. The assertion grants no workforce permissions. */
export function encodeEmploymentAttestation(attestation: EmploymentAttestation): Uint8Array {
  const {issuerReference, subjectReference, relationshipReference, startDate, endDate, observedOn, roleName} = attestation
  if (required.some(key => !Object.hasOwn(attestation, key))
    || Object.keys(attestation).some(key => !required.includes(key) && key !== 'endDate' && key !== 'roleName')
    || ![issuerReference, subjectReference, relationshipReference].every(isReference)
    || !calendarDate(startDate) || !calendarDate(observedOn) || startDate > observedOn
    || (endDate !== undefined && (!calendarDate(endDate) || endDate < startDate || endDate > observedOn))
    || (roleName !== undefined && (typeof roleName !== 'string' || roleName.length === 0 || roleName.length > 120
      || roleName !== roleName.trim() || /\p{Cc}/u.test(roleName)))) throw new TypeError('Invalid employment attestation.')
  return encoder.encode(canonicalize({profile, issuerReference, subjectReference, relationshipReference,
    startDate, endDate, observedOn, roleName}))
}

export function encodeEmploymentAttestationStatus(version: string, snapshot: OfflineSignerStatus): Uint8Array {
  return encodeOfflineSignerStatus({...snapshot, scope: statusScope(snapshot.scope, version)}, statusProfile)
}

/** The owner chooses approved versions before untrusted evidence is opened. */
export async function verifyEmploymentHistory(
  evidence: readonly EmploymentEvidence[], policy: EmploymentHistoryPolicy, cryptography: ICryptography,
): Promise<EmploymentHistoryResult> {
  const selected = new Set(policy.selectedVersions)
  if (!isReference(policy.subjectReference) || !selected.size || selected.size > maxEntries
    || selected.size !== policy.selectedVersions.length || evidence.length > maxEntries) return {status: 'selection-invalid'}
  const available = new Map<string, {bytes: Uint8Array; facts: EmploymentAttestation; source: EmploymentEvidence}>()
  const relationships = new Set<string>()
  try {
    for (const version of selected) assertSha3_384EvidenceContentId(version)
    for (const source of evidence) {
      const {bytes, facts} = decodeAttestation(source.attestation)
      const version = contentId(bytes)
      const relationship = JSON.stringify([facts.issuerReference, facts.relationshipReference])
      if (!selected.has(version) || relationships.has(relationship) || facts.subjectReference !== policy.subjectReference) {
        return {status: 'selection-mismatch'}
      }
      relationships.add(relationship)
      available.set(version, {bytes, facts, source})
    }
  } catch {
    return {status: 'selection-invalid'}
  }
  const entries: EmploymentHistoryEntry[] = []
  for (const version of selected) {
    const item = available.get(version)
    entries.push(item
      ? await verifyEntry(version, item.bytes, item.facts, item.source, policy, cryptography)
      : {version, status: 'credential-missing'})
  }
  return {status: entries.every(entry => entry.status === 'verified') ? 'verified' : 'incomplete', entries}
}

async function verifyEntry(
  version: string, bytes: Uint8Array, facts: EmploymentAttestation, evidence: EmploymentEvidence,
  policy: EmploymentHistoryPolicy, cryptography: ICryptography,
): Promise<EmploymentHistoryEntry> {
  const fail = (status: EntryFailure): EmploymentHistoryEntry => ({version, status})
  let detachedProof: string
  try {
    if (!Array.isArray(evidence.qrParts) || evidence.qrParts.length !== 2
      || evidence.qrParts.some(part => typeof part !== 'string' || part.length > 16384)) return fail('proof-invalid')
    detachedProof = decodePostQuantumDetachedProofQr(evidence.qrParts)
  } catch {
    return fail('proof-invalid')
  }
  if (!evidence.snapshot) return fail('trust-missing')
  const {issuerReference, startDate, endDate, observedOn} = facts
  let snapshot: OfflineSignerStatus
  try {
    const configured = await policy.resolveTrust(issuerReference, version)
    if (!configured) return fail('trust-missing')
    const trust = {...configured, key: {...configured.key}, scope: statusScope(configured.scope, version)}
    snapshot = await readOfflineSignerStatus(evidence.snapshot, statusProfile, () => trust.key, cryptography)
    const status = checkOfflineSignerStatus(snapshot, trust, issuerReference)
    if (status !== 'active') return fail(status === 'revoked' ? 'credential-revoked' : status)
    if (Date.parse(observedOn) > snapshot.issuedAt) return fail('trust-invalid')
  } catch {
    return fail('trust-invalid')
  }
  try {
    await verifyDocumentProofSet({
      policy: 'independent', manifestBytes: bytes, requiredSignerKeys: [snapshot.key], detachedProofs: [detachedProof],
    }, cryptography)
  } catch {
    return fail('proof-invalid')
  }
  return {version, status: 'verified', issuerReference, startDate, ...(endDate ? {endDate} : {}),
    observedOn, trustAsOf: snapshot.issuedAt}
}

function decodeAttestation(input: Uint8Array) {
  if (!(input instanceof Uint8Array) || input.length === 0 || input.length > 4096) throw new TypeError('Invalid employment evidence.')
  const bytes = new Uint8Array(input)
  const {profile: supplied, ...facts} = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes))
  if (supplied !== profile) throw new TypeError('Unsupported employment evidence profile.')
  const canonical = encodeEmploymentAttestation(facts)
  if (canonical.length !== bytes.length || !canonical.every((byte, index) => byte === bytes[index])) {
    throw new TypeError('Noncanonical employment evidence.')
  }
  return {bytes, facts: facts as EmploymentAttestation}
}

function statusScope(scope: string, version: string) {
  if (!isReference(scope)) throw new TypeError('Invalid employment status scope.')
  assertSha3_384EvidenceContentId(version)
  return contentId(encoder.encode(JSON.stringify([statusProfile, scope, version])))
}

function contentId(bytes: Uint8Array) {
  return buildSha3_384EvidenceContentIdFromDigest(sha3_384(bytes))
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && reference.test(value)
}

function calendarDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(value)) return false
  const epoch = Date.parse(value)
  return Number.isFinite(epoch) && new Date(epoch).toISOString().slice(0, 10) === value
}
