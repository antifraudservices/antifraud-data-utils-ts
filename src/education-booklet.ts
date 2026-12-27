import {sha3_384} from '@noble/hashes/sha3.js'
import canonicalizeModule from 'canonicalize'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {decodePostQuantumDetachedProofQr} from './cryptography/post-quantum-detached-qr.js'
import {decodePortableEvidenceBytes} from './portable-evidence-bytes.js'
import {verifyDocumentProofSet} from './document-proof-chain.js'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from './identity-assurance/identity-evidence.js'
import {
  defineQualificationClassificationReference, QualificationType,
  type ProfessionalQualification, type QualificationClassificationReference,
} from './identity-assurance/professional-qualification.js'
import {
  checkOfflineSignerStatus, encodeOfflineSignerStatus, readOfflineSignerStatus,
  type OfflineSignerStatus, type OfflineSignerTrustPolicy, type SignedOfflineSignerStatus,
} from './offline-signer-status.js'

const canonicalize = canonicalizeModule as unknown as (data: unknown) => string
const encoder = new TextEncoder()
const indexProfile = 'education-booklet-selection-v1'
const credentialProfile = 'qualification-document-manifest-v1'
const statusProfile = 'qualification-document-status-v1'
const reference = /^[^\s\p{Cc}]{1,256}$/u
const maximumCredentials = 16
const maximumBookletOriginalBytes = 48 * 1024 * 1024

type QualificationFile =
  | Readonly<{role: 'credential-pdf'; mediaType: 'application/pdf'; contentId: string}>
  | Readonly<{role: 'credential-json'; mediaType: 'application/json'; contentId: string}>

export type EducationCredentialManifest = Readonly<{
  qualificationReference: ProfessionalQualification['id']
  subjectReference: ProfessionalQualification['subjectReference']
  issuerReference: ProfessionalQualification['issuer']['organizationReference']
  type: ProfessionalQualification['type']
  classification: QualificationClassificationReference
  documents: readonly QualificationFile[]
}>

export type EducationBookletSelection = Readonly<{
  subjectReference: string
  credentialVersions: readonly string[]
}>

type EducationCredentialInput = Readonly<{
  manifest: Uint8Array
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[]
  qrParts: readonly string[]
  snapshot?: SignedOfflineSignerStatus
}>

export type EducationBookletPolicy = Readonly<{
  subjectReference: string
  bookletVersion: string
  resolveTrust(issuerReference: string, credentialVersion: string): Promise<OfflineSignerTrustPolicy | undefined>
}>

type EntryFailure = 'credential-missing' | 'original-missing' | 'original-invalid' | 'proof-incomplete' | 'proof-invalid'
  | 'trust-invalid' | 'trust-stale' | 'trust-missing' | 'credential-revoked'
type BookletEntry = Readonly<{credentialVersion: string}> & (
  | Readonly<{status: EntryFailure}>
  | Readonly<{status: 'verified'; qualificationReference: string; issuerReference: string;
      type: EducationCredentialManifest['type']; classification: QualificationClassificationReference;
      verifiedOriginals: number; trustAsOf: number}>
)

export type EducationBookletResult = Readonly<{status: 'selection-invalid' | 'selection-mismatch'}>
  | Readonly<{status: 'verified' | 'incomplete'; bookletVersion: string; entries: readonly BookletEntry[]}>

export function encodeEducationCredentialManifest(manifest: EducationCredentialManifest): Uint8Array {
  const {qualificationReference, subjectReference, issuerReference, type, classification, documents} = manifest
  if (Object.keys(manifest).length !== 6 || ![qualificationReference, subjectReference, issuerReference].every(isReference)
    || !Object.values(QualificationType).includes(type) || !Array.isArray(documents) || !documents.length || documents.length > 2) {
    throw new TypeError('Invalid qualification document manifest.')
  }
  const roles = new Set<string>()
  const originals = new Set<string>()
  for (const document of documents) {
    if (!document || Object.keys(document).length !== 3 || typeof document.contentId !== 'string'
      || (document.role !== 'credential-pdf' && document.role !== 'credential-json')
      || document.mediaType !== (document.role === 'credential-pdf' ? 'application/pdf' : 'application/json')
      || roles.has(document.role) || originals.has(document.contentId)) throw new TypeError('Invalid qualification source file.')
    assertSha3_384EvidenceContentId(document.contentId)
    roles.add(document.role)
    originals.add(document.contentId)
  }
  const code = defineQualificationClassificationReference(classification)
  return encoder.encode(canonicalize({profile: credentialProfile, qualificationReference, subjectReference,
    issuerReference, type, classification: code, documents}))
}

/** Reads only the exact canonical representation signed by the qualification issuer. */
export function decodeEducationCredentialManifest(input: Uint8Array) {
  return readCanonical(input, credentialProfile, encodeEducationCredentialManifest)
}

export function encodeEducationBooklet(selection: EducationBookletSelection): Uint8Array {
  const {subjectReference, credentialVersions} = selection
  if (Object.keys(selection).length !== 2 || !isReference(subjectReference) || !Array.isArray(credentialVersions)
    || !credentialVersions.length || credentialVersions.length > maximumCredentials
    || new Set(credentialVersions).size !== credentialVersions.length) throw new TypeError('Invalid education booklet selection.')
  credentialVersions.forEach(assertSha3_384EvidenceContentId)
  return encoder.encode(canonicalize({profile: indexProfile, subjectReference, credentialVersions}))
}

/** A trusted status authority signs the active or revoked state for one exact credential version and issuer key. */
export function encodeEducationCredentialStatus(version: string, snapshot: OfflineSignerStatus): Uint8Array {
  return encodeOfflineSignerStatus({...snapshot, scope: credentialScope(snapshot.scope, version)}, statusProfile)
}

export const maximumEducationBookletPackageBytes = 45 * 1024 * 1024

/** Decode an exported copy. The recipient must independently provide subject, selection and issuer trust policy. */
export function decodeEducationBookletPackage(input: Uint8Array): Readonly<{
  index: Uint8Array
  bookletVersion: string
  credentials: readonly EducationCredentialInput[]
}> {
  if (!(input instanceof Uint8Array) || !input.length || input.length > maximumEducationBookletPackageBytes) {
    throw new TypeError('Invalid portable education booklet size.')
  }
  const {profile, bookletVersion, index: indexText, credentials: sources} = exactPackageObject(
    JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(input)),
    ['profile', 'bookletVersion', 'index', 'credentials'],
  )
  const index = decodePortableEvidenceBytes(indexText, 16384)
  const {manifest: selection} = readCanonical(index, indexProfile, encodeEducationBooklet)
  if (profile !== 'offline-education-booklet-v1' || typeof bookletVersion !== 'string'
    || bookletVersion !== contentId(index) || !Array.isArray(sources) || sources.length !== selection.credentialVersions.length) {
    throw new TypeError('Invalid portable education booklet selection.')
  }

  const remaining = new Set(selection.credentialVersions)
  let available = 32 * 1024 * 1024
  const credentials = sources.map((source: unknown): EducationCredentialInput => {
    const {manifest: manifestText, originals: files, qrParts, snapshot} = exactPackageObject(
      source, ['manifest', 'originals', 'qrParts', 'snapshot'],
    )
    const manifest = decodePortableEvidenceBytes(manifestText, 16384)
    if (!remaining.delete(contentId(manifest)) || !Array.isArray(qrParts) || qrParts.length !== 2
      || qrParts.some(part => typeof part !== 'string' || !part.length || part.length > 16384)
      || !Array.isArray(files) || !files.length || files.length > 2) {
      throw new TypeError('Invalid portable education credential.')
    }
    const {bytes: statusText, proof} = exactPackageObject(snapshot, ['bytes', 'proof'])
    if (typeof proof !== 'string' || !proof.length || proof.length > 16384) throw new TypeError('Invalid education status proof.')
    const originals = files.map((file: unknown) => {
      const {contentId: id, bytes: text} = exactPackageObject(file, ['contentId', 'bytes'])
      if (typeof id !== 'string') throw new TypeError('Invalid education original identifier.')
      assertSha3_384EvidenceContentId(id)
      const bytes = decodePortableEvidenceBytes(text, available)
      available -= bytes.byteLength
      return {contentId: id, bytes}
    })
    return {manifest, originals, qrParts, snapshot: {bytes: decodePortableEvidenceBytes(statusText, 16384), proof}}
  })
  return {index, bookletVersion, credentials}
}

function exactPackageObject<const Keys extends string>(input: unknown, keys: readonly Keys[]): Record<Keys, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || Object.keys(input).length !== keys.length || keys.some(key => !Object.hasOwn(input, key))) {
    throw new TypeError('Unexpected portable education booklet fields.')
  }
  return input as Record<Keys, unknown>
}

export async function verifyEducationBooklet(
  input: Readonly<{index: Uint8Array; credentials: readonly EducationCredentialInput[]}>,
  policy: EducationBookletPolicy,
  cryptography: ICryptography,
): Promise<EducationBookletResult> {
  let index: ReturnType<typeof readCanonical<EducationBookletSelection>>
  const credentials = new Map<string, {bytes: Uint8Array; manifest: EducationCredentialManifest; evidence: EducationCredentialInput}>()
  try {
    index = readCanonical(input.index, indexProfile, encodeEducationBooklet)
    if (input.credentials.length > maximumCredentials) return {status: 'selection-invalid'}
    let originalBytes = 0
    for (const evidence of input.credentials) {
      const source = decodeEducationCredentialManifest(evidence.manifest)
      const version = contentId(source.bytes)
      if (credentials.has(version) || !index.manifest.credentialVersions.includes(version)
        || source.manifest.subjectReference !== index.manifest.subjectReference) return {status: 'selection-mismatch'}
      if (evidence.originals.length > 2) return {status: 'selection-invalid'}
      for (const original of evidence.originals) {
        if (!(original.bytes instanceof Uint8Array)) return {status: 'selection-invalid'}
        originalBytes += original.bytes.byteLength
        if (originalBytes > maximumBookletOriginalBytes) return {status: 'selection-invalid'}
      }
      credentials.set(version, {...source, evidence})
    }
  } catch {
    return {status: 'selection-invalid'}
  }
  const bookletVersion = contentId(index.bytes)
  if (bookletVersion !== policy.bookletVersion || index.manifest.subjectReference !== policy.subjectReference) {
    return {status: 'selection-mismatch'}
  }
  const entries: BookletEntry[] = []
  for (const credentialVersion of index.manifest.credentialVersions) {
    const selected = credentials.get(credentialVersion)
    entries.push(selected
      ? await verifyEntry(credentialVersion, selected, policy, cryptography)
      : {credentialVersion, status: 'credential-missing'})
  }
  return {status: entries.every(entry => entry.status === 'verified') ? 'verified' : 'incomplete', bookletVersion, entries}
}

async function verifyEntry(
  credentialVersion: string,
  selected: {bytes: Uint8Array; manifest: EducationCredentialManifest; evidence: EducationCredentialInput},
  policy: EducationBookletPolicy,
  cryptography: ICryptography,
): Promise<BookletEntry> {
  const {manifest, evidence, bytes} = selected
  const fail = (status: EntryFailure) => ({credentialVersion, status})
  const expected = new Set(manifest.documents.map(document => document.contentId))
  for (const original of evidence.originals) {
    if (!expected.delete(original.contentId) || !original.bytes.length
      || original.bytes.length > maximumBookletOriginalBytes || contentId(original.bytes) !== original.contentId) return fail('original-invalid')
  }
  if (expected.size) return fail('original-missing')
  if (evidence.qrParts.length < 2) return fail('proof-incomplete')
  let detached: string
  try {
    if (evidence.qrParts.length !== 2 || evidence.qrParts.some(part => typeof part !== 'string' || part.length > 16384)) {
      return fail('proof-invalid')
    }
    detached = decodePostQuantumDetachedProofQr(evidence.qrParts)
  } catch {
    return fail('proof-invalid')
  }
  if (!evidence.snapshot) return fail('trust-missing')
  let issuerStatus: OfflineSignerStatus
  try {
    const configured = await policy.resolveTrust(manifest.issuerReference, credentialVersion)
    if (!configured) return fail('trust-missing')
    const trust = {...configured, key: {...configured.key}, scope: credentialScope(configured.scope, credentialVersion)}
    issuerStatus = await readOfflineSignerStatus(evidence.snapshot, statusProfile, () => trust.key, cryptography)
    const status = checkOfflineSignerStatus(issuerStatus, trust, manifest.issuerReference)
    if (status !== 'active') return fail(status === 'revoked' ? 'credential-revoked' : status)
  } catch {
    return fail('trust-invalid')
  }
  try {
    await verifyDocumentProofSet({
      policy: 'independent', manifestBytes: bytes, requiredSignerKeys: [issuerStatus.key], detachedProofs: [detached],
    }, cryptography)
  } catch {
    return fail('proof-invalid')
  }
  return {credentialVersion, status: 'verified', issuerReference: manifest.issuerReference,
    qualificationReference: manifest.qualificationReference, type: manifest.type, classification: manifest.classification,
    trustAsOf: issuerStatus.issuedAt, verifiedOriginals: manifest.documents.length}
}

function readCanonical<T>(input: Uint8Array, profile: string, encode: (value: T) => Uint8Array): {bytes: Uint8Array; manifest: T} {
  if (!(input instanceof Uint8Array) || !input.length || input.length > 16384) throw new TypeError('Invalid education evidence size.')
  const bytes = new Uint8Array(input)
  const {profile: suppliedProfile, ...manifest} = JSON.parse(new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes))
  if (suppliedProfile !== profile) throw new TypeError('Unsupported education evidence profile.')
  const canonical = encode(manifest)
  if (canonical.length !== bytes.length || !canonical.every((byte, index) => byte === bytes[index])) {
    throw new TypeError('Noncanonical education evidence.')
  }
  return {bytes, manifest}
}

function isReference(input: unknown): input is string {
  return typeof input === 'string' && reference.test(input)
}

function credentialScope(scope: string, version: string): string {
  if (!isReference(scope)) throw new TypeError('Invalid education status scope.')
  assertSha3_384EvidenceContentId(version)
  return contentId(encoder.encode(JSON.stringify([statusProfile, scope, version])))
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(sha3_384(bytes))
}
