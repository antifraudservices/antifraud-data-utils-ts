import {sha3_384} from '@noble/hashes/sha3.js'
import canonicalizeModule from 'canonicalize'
import type {PinnedVerificationKey} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {verifyDocumentProofSet} from './document-proof-chain.js'
import {
  assertSha3_384EvidenceContentId,
  buildSha3_384EvidenceContentIdFromDigest,
} from './identity-assurance/identity-evidence.js'

const canonicalize = canonicalizeModule as unknown as (input: unknown) => string
const profile = 'invoice-document-manifest-v1'
const manifestByteLimit = 64 * 1024
const encoder = new TextEncoder()

type InvoiceDocumentRole = 'invoice-ubl' | 'invoice-pdf' | 'despatch' | 'receipt' | 'service-acceptance'

export type InvoiceDocumentReference = Readonly<{
  role: InvoiceDocumentRole
  documentReference: string
  contentId: string
  mediaType: string
}>

export type InvoiceDocumentManifest = Readonly<{
  issuerReference: string
  invoiceReference: string
  documents: readonly InvoiceDocumentReference[]
}>

type VerifyInvoiceDocumentManifest = Readonly<{
  manifestBytes: Uint8Array
  proof: string
  trustedIssuer: Readonly<{reference: string; key: PinnedVerificationKey}>
  originals: readonly Readonly<{contentId: string; bytes: Uint8Array}>[]
}>

export function encodeInvoiceDocumentManifest(input: InvoiceDocumentManifest): Uint8Array {
  return encoder.encode(canonicalize({profile, ...validateInvoiceDocumentManifest(input)}))
}

/** Verify the issuer binding and complete evidence set before passing an invoice to a consumer. */
export async function verifyInvoiceDocumentManifest(input: VerifyInvoiceDocumentManifest, cryptography: ICryptography) {
  const {manifest, bytes} = decodeInvoiceDocumentManifest(input.manifestBytes)
  if (manifest.issuerReference !== input.trustedIssuer.reference) {
    throw new Error('The invoice manifest does not match the trusted issuer.')
  }
  assertOriginalSet(manifest.documents, input.originals)
  await verifyDocumentProofSet({
    policy: 'independent', manifestBytes: bytes, requiredSignerKeys: [input.trustedIssuer.key],
    detachedProofs: [input.proof],
  }, cryptography)
  return Object.freeze({manifest, versionId: contentId(bytes)})
}

/** Read the exact canonical claims for an invoice. Reading claims does not verify issuer authority. */
export function decodeInvoiceDocumentManifest(manifestBytes: Uint8Array): Readonly<{
  manifest: InvoiceDocumentManifest
  bytes: Uint8Array
}> {
  if (!(manifestBytes instanceof Uint8Array) || !manifestBytes.byteLength
    || manifestBytes.byteLength > manifestByteLimit) {
    throw new TypeError('Invalid invoice document manifest size.')
  }
  const bytes = new Uint8Array(manifestBytes)
  const parsed: unknown = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes))
  if (!parsed || typeof parsed !== 'object' || !('profile' in parsed) || parsed.profile !== profile) {
    throw new TypeError('Unsupported invoice document manifest profile.')
  }
  const {profile: version, ...claims} = parsed
  const manifest = validateInvoiceDocumentManifest(claims)
  const canonical = encodeInvoiceDocumentManifest(manifest)
  if (canonical.byteLength !== bytes.byteLength || !canonical.every((byte, index) => byte === bytes[index])) {
    throw new TypeError('The invoice manifest is not in canonical form.')
  }
  return {manifest, bytes}
}

function assertOriginalSet(
  documents: readonly InvoiceDocumentReference[],
  originals: VerifyInvoiceDocumentManifest['originals'],
): void {
  const expected = new Set(documents.map(document => document.contentId))
  for (const original of originals) {
    if (!expected.delete(original.contentId) || !(original.bytes instanceof Uint8Array)
      || !original.bytes.byteLength || contentId(original.bytes) !== original.contentId) {
      throw new Error('A supplied original does not match an exact invoice document reference.')
    }
  }
  if (expected.size) throw new Error('The invoice document set is incomplete.')
}

function validateInvoiceDocumentManifest(input: unknown): InvoiceDocumentManifest {
  const {issuerReference, invoiceReference, documents} = exactFields(input, ['issuerReference', 'invoiceReference', 'documents'])
  requireReference(issuerReference)
  requireReference(invoiceReference)
  if (!Array.isArray(documents) || documents.length < 2 || documents.length > 64) {
    throw new TypeError('An invoice manifest requires its two representations and bounded fulfillment references.')
  }
  const payloads = new Set<string>()
  const referenceKeys = new Set<string>()
  const entries = documents.map(entry => {
    const {role, contentId, documentReference, mediaType} = exactFields(
      entry, ['role', 'documentReference', 'contentId', 'mediaType'],
    )
    requireReference(documentReference)
    if ((role !== 'invoice-ubl' && role !== 'invoice-pdf' && role !== 'despatch' && role !== 'receipt' && role !== 'service-acceptance')
      || (mediaType !== 'application/xml' && mediaType !== 'application/pdf')
      || typeof contentId !== 'string' || contentId.length > 80) {
      throw new TypeError('Unsupported invoice document role, content identifier or media type.')
    }
    assertSha3_384EvidenceContentId(contentId)
    if (role === 'invoice-ubl' ? mediaType !== 'application/xml' || documentReference !== invoiceReference
      : role === 'invoice-pdf' && (mediaType !== 'application/pdf' || documentReference !== invoiceReference)) {
      throw new TypeError('An invoice representation must refer to the same invoice and match its media type.')
    }
    const reference = JSON.stringify([role, documentReference])
    if (referenceKeys.has(reference) || payloads.has(contentId)) throw new TypeError('Duplicate invoice document reference.')
    referenceKeys.add(reference)
    payloads.add(contentId)
    return Object.freeze({role, documentReference, contentId, mediaType})
  })
  if (!entries.some(entry => entry.role === 'invoice-ubl') || !entries.some(entry => entry.role === 'invoice-pdf')) {
    throw new TypeError('Both the UBL and PDF representations of the invoice are required.')
  }
  return Object.freeze({issuerReference, invoiceReference, documents: Object.freeze(entries)})
}

function exactFields<const Keys extends string>(input: unknown, keys: readonly Keys[]): Record<Keys, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || Object.keys(input).length !== keys.length || keys.some(key => !Object.hasOwn(input, key))) {
    throw new TypeError('Unexpected invoice document manifest fields.')
  }
  return input as Record<Keys, unknown>
}

function requireReference(value: unknown): asserts value is string {
  if (typeof value !== 'string' || !value || value.length > 180 || value.trim() !== value || /[\p{Cc}\p{Cs}]/u.test(value)) {
    throw new TypeError('An unambiguous invoice document reference is required.')
  }
}

function contentId(bytes: Uint8Array): string {
  return buildSha3_384EvidenceContentIdFromDigest(sha3_384(bytes))
}
