import {sha3_384} from '@noble/hashes/sha3.js'
import canonicalizeModule from 'canonicalize'
import type {PinnedVerificationKey} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {verifyDocumentProofSet} from './document-proof-chain.js'
import {
  assertSha3_384EvidenceContentId,
  buildSha3_384EvidenceContentIdFromDigest,
} from './identity-assurance/identity-evidence.js'
import type {InvoiceDocumentReference} from './invoice-document-manifest.js'

const canonicalize = canonicalizeModule as unknown as (input: unknown) => string
const referenceShape = /^[^\p{Cc}\p{Cs}]{1,180}$/u
const proofShape = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u

export type FulfillmentAcceptance = Readonly<{
  supplierReference: string
  receiverReference: string
  role: 'receipt' | 'service-acceptance'
  documentReference: string
  contentId: string
}>

/** Acceptance can be signed before invoicing. It binds the original, purpose and both parties. */
export function encodeFulfillmentAcceptance(input: FulfillmentAcceptance): Uint8Array {
  const {supplierReference, receiverReference, role, documentReference, contentId} = input
  if (Object.keys(input).length !== 5 || supplierReference === receiverReference
    || (role !== 'receipt' && role !== 'service-acceptance')
    || ![supplierReference, receiverReference, documentReference].every(value =>
      typeof value === 'string' && value.trim() === value && referenceShape.test(value))
    || typeof contentId !== 'string' || contentId.length > 80) {
    throw new TypeError('A fulfillment acceptance requires an exact original and two distinct parties.')
  }
  assertSha3_384EvidenceContentId(contentId)
  return new TextEncoder().encode(canonicalize({
    profile: 'fulfillment-acceptance-v1', supplierReference, receiverReference, role, documentReference, contentId,
  }))
}

export type VerifyFulfillmentAcceptance = Readonly<{
  supplierReference: string
  document: InvoiceDocumentReference
  original: Uint8Array
  proof: string
  trustedReceiver: Readonly<{reference: string; key: PinnedVerificationKey}>
}>

/** Rebuild the signed statement solely from transaction context and the verified invoice link. */
export async function verifyFulfillmentAcceptance(input: VerifyFulfillmentAcceptance, cryptography: ICryptography): Promise<void> {
  const {supplierReference, document, original, proof, trustedReceiver} = input
  const {role, documentReference, contentId} = document
  if (role !== 'receipt' && role !== 'service-acceptance') throw new TypeError('Use a receipt or service acceptance original.')
  const payload = encodeFulfillmentAcceptance({supplierReference, receiverReference: trustedReceiver.reference, role, documentReference, contentId})
  if (!(original instanceof Uint8Array) || !original.byteLength
    || buildSha3_384EvidenceContentIdFromDigest(sha3_384(original)) !== contentId
    || typeof proof !== 'string' || proof.length > 16384 || !proofShape.test(proof)) {
    throw new Error('The fulfillment acceptance does not identify the exact original and detached proof.')
  }
  await verifyDocumentProofSet({
    policy: 'independent', manifestBytes: payload, requiredSignerKeys: [trustedReceiver.key], detachedProofs: [proof],
  }, cryptography)
}
