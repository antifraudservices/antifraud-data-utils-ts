import {sha3_384} from '@noble/hashes/sha3.js'
import {decodeProtectedHeader} from 'jose'
import {verifyPinnedDetachedJws, type PinnedVerificationKey} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {buildSha3_384EvidenceContentIdFromDigest} from './identity-assurance/identity-evidence.js'
import {computeRfc7638JwkThumbprint} from './jwk-thumbprints.js'

const encoder = new TextEncoder()
const detachedJws = /^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/u
const postQuantumAlgorithms = new Set(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])

export type DocumentProofSet = Readonly<{
  policy: 'independent' | 'ordered'
  manifestBytes: Uint8Array
  /** Keys are authorized by the caller. For ordered proofs this is the required signing order. */
  requiredSignerKeys: readonly PinnedVerificationKey[]
  detachedProofs: readonly string[]
}>

/** Encode the detached payload for a countersignature of one exact manifest and predecessor. */
export function buildDocumentCountersignaturePayload(manifestBytes: Uint8Array, previousProof: string): Uint8Array {
  assertManifest(manifestBytes)
  if (typeof previousProof !== 'string' || !detachedJws.test(previousProof)) {
    throw new Error('The previous detached document proof is required.')
  }
  return encoder.encode(JSON.stringify([
    'document-countersignature-v1',
    buildSha3_384EvidenceContentIdFromDigest(sha3_384(manifestBytes)),
    buildSha3_384EvidenceContentIdFromDigest(sha3_384(encoder.encode(previousProof))),
  ]))
}

/** Verify mandatory post-quantum proofs against an externally authorized key set and proof policy. */
export async function verifyDocumentProofSet(input: DocumentProofSet, cryptography: ICryptography): Promise<void> {
  const {policy} = input
  assertManifest(input.manifestBytes)
  const manifest = new Uint8Array(input.manifestBytes)
  const proofs = [...input.detachedProofs]
  const keys = input.requiredSignerKeys.map(key => ({...key}))
  if ((policy !== 'independent' && policy !== 'ordered') || !keys.length || proofs.length !== keys.length) {
    throw new Error('The required document proof set is incomplete or invalid.')
  }

  const requiredSequencedIds: string[] = []
  const remaining = new Map<string, PinnedVerificationKey>()
  const thumbprints = new Set<string>()
  for (const key of keys) {
    if (typeof key.kid !== 'string' || !key.kid.trim() || remaining.has(key.kid)
      || key.kty !== 'AKP' || !postQuantumAlgorithms.has(key.alg ?? '')) {
      throw new Error('The document proof policy requires distinct authorized post-quantum keys.')
    }
    const thumbprint = computeRfc7638JwkThumbprint(key)
    if (thumbprints.has(thumbprint)) throw new Error('The document proof policy requires distinct authorized post-quantum keys.')
    thumbprints.add(thumbprint)
    remaining.set(key.kid, key)
    requiredSequencedIds.push(key.kid)
  }

  for (const [position, proof] of proofs.entries()) {
    const {kid} = decodeProtectedHeader(proof)
    if (typeof kid !== 'string' || (policy === 'ordered' && kid !== requiredSequencedIds[position])) {
      throw new Error('The document proof does not match the authorized signer or signing order.')
    }
    const key = remaining.get(kid)
    if (!key) throw new Error('The document proof does not match an unused authorized signer.')
    const predecessor = policy === 'ordered' ? proofs[position - 1] : undefined
    const payload = predecessor === undefined ? manifest : buildDocumentCountersignaturePayload(manifest, predecessor)
    await verifyPinnedDetachedJws(payload, proof, key, cryptography)
    remaining.delete(kid)
  }
}

function assertManifest(bytes: Uint8Array): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new Error('The exact unsigned document manifest is required.')
  }
}
