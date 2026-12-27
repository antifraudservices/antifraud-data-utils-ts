import canonicalizeModule from 'canonicalize'
import {decodeProtectedHeader} from 'jose'
import {verifyPinnedDetachedJws, type PinnedVerificationKey} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import type {MldsaPublicJwk} from './cryptography/types.js'

const canonicalize = canonicalizeModule as unknown as (value: unknown) => string
const encoder = new TextEncoder()
const reference = /^[^\s\p{Cc}]{1,256}$/u
const maximumProofLength = 16384

export type OfflineSignerStatus = Readonly<{
  scope: string
  revision: number
  issuedAt: number
  validUntil: number
  issuerReference: string
  status: 'active' | 'revoked'
  key: MldsaPublicJwk & {kid: string}
}>

export type OfflineSignerTrustPolicy = Readonly<{
  key: PinnedVerificationKey
  scope: string
  minimumRevision: number
  maxAgeMs: number
  now: number
}>

export type SignedOfflineSignerStatus = Readonly<{bytes: Uint8Array; proof: string}>

export function encodeOfflineSignerStatus(snapshot: OfflineSignerStatus, profile: string): Uint8Array {
  return encoder.encode(canonicalize({profile, ...validateSnapshot(snapshot)}))
}

export function checkOfflineSignerStatus(
  trusted: OfflineSignerStatus, policy: OfflineSignerTrustPolicy, expectedReference: string,
): 'active' | 'revoked' | 'trust-invalid' | 'trust-stale' {
  if (trusted.issuerReference !== expectedReference) return 'trust-invalid'
  return checkOfflineTrustWindow(trusted, policy) ?? trusted.status
}

export function checkOfflineTrustWindow(
  trusted: Pick<OfflineSignerStatus, 'scope' | 'revision' | 'issuedAt' | 'validUntil'>,
  policy: OfflineSignerTrustPolicy,
): 'trust-invalid' | 'trust-stale' | undefined {
  const {scope, minimumRevision, maxAgeMs, now} = policy
  if (trusted.scope !== scope || !Number.isSafeInteger(minimumRevision) || minimumRevision < 1
    || !Number.isSafeInteger(now) || !Number.isSafeInteger(maxAgeMs) || maxAgeMs < 1) return 'trust-invalid'
  if (trusted.revision < minimumRevision || now < trusted.issuedAt
    || now >= trusted.validUntil || now - trusted.issuedAt >= maxAgeMs) return 'trust-stale'
}

export async function readOfflineSignerStatus(
  snapshot: SignedOfflineSignerStatus,
  snapshotProfile: string,
  resolveKey: (issuerReference: string) => PinnedVerificationKey | undefined,
  cryptography: ICryptography,
): Promise<OfflineSignerStatus> {
  if (!(snapshot.bytes instanceof Uint8Array) || !snapshot.bytes.length || snapshot.bytes.length > 16384
    || typeof snapshot.proof !== 'string' || snapshot.proof.length > maximumProofLength) throw new Error('Invalid issuer status envelope.')
  const bytes = new Uint8Array(snapshot.bytes)
  const text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes)
  const parsed = JSON.parse(text)
  if (!parsed || parsed.profile !== snapshotProfile) throw new Error('Invalid issuer status profile.')
  const {profile: _profile, ...claims} = parsed
  const trusted = validateSnapshot(claims)
  if (text !== canonicalize({profile: snapshotProfile, ...trusted})) throw new Error('Invalid issuer status encoding.')
  const proof = snapshot.proof
  const pinned = resolveKey(trusted.issuerReference)
  const key = pinned && {...pinned}
  if (!key?.kid || decodeProtectedHeader(proof).kid !== key.kid) throw new Error('Invalid issuer status authority.')
  await verifyPinnedDetachedJws(bytes, proof, key, cryptography)
  return trusted
}

function validateSnapshot(value: OfflineSignerStatus): OfflineSignerStatus {
  const {scope, revision, issuedAt, validUntil, issuerReference, status, key} = value
  if (Object.keys(value).length !== 7 || typeof scope !== 'string' || !reference.test(scope)
    || typeof issuerReference !== 'string' || !reference.test(issuerReference)
    || !Number.isSafeInteger(revision) || revision < 1
    || !Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(validUntil) || validUntil <= issuedAt
    || (status !== 'active' && status !== 'revoked')) {
    throw new TypeError('Invalid offline invoice issuer status.')
  }
  return {scope, revision, issuedAt, validUntil, issuerReference, status, key: readOfflineStatusKey(key)}
}

export function readOfflineStatusKey(value: unknown): OfflineSignerStatus['key'] {
  const key = value as Partial<OfflineSignerStatus['key']> | undefined
  if (!key || Object.keys(key).length !== 4 || key.kty !== 'AKP'
    || !key.alg || !['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].includes(key.alg)
    || typeof key.kid !== 'string' || !reference.test(key.kid)
    || typeof key.pub !== 'string' || !/^[A-Za-z0-9_-]{1,4000}$/u.test(key.pub)) {
    throw new TypeError('Invalid offline status key.')
  }
  return {kty: key.kty, alg: key.alg, pub: key.pub, kid: key.kid}
}
