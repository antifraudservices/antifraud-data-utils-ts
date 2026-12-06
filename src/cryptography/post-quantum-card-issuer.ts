// Copyright 2026 Antifraud Services Inc. under the Apache License, Version 2.0.
import { readSignedCardDocument } from './post-quantum-card-document.js'
import { Content } from './content.js'
import { readPostQuantumCard } from './post-quantum-card-qr.js'
import type { PostQuantumCardAlgorithm } from './post-quantum-card-qr.js'
import type { MldsaPublicJwk } from './types.js'

export type TrustedPostQuantumCardIssuerKey = Readonly<{
  issuer: string
  keyId: string
  publicJwk: MldsaPublicJwk & { alg: PostQuantumCardAlgorithm }
}>

/** Verifies against keys already trusted by the caller and binds the signed issuer to that key. */
export async function verifyPostQuantumCardJson(
  parts: readonly string[],
  trustedKeys: readonly TrustedPostQuantumCardIssuerKey[],
): Promise<Readonly<Record<string, unknown> & { iss: string }>> {
  let trustedIssuer: string | undefined
  const payload = await readPostQuantumCard(parts, async ({ algorithm, keyId, signature, toBeSigned }) => {
    const id = Array.from(keyId, byte => byte.toString(16).padStart(2, '0')).join('')
    const matches = trustedKeys.filter(key => typeof key?.issuer === 'string' && key.issuer.length > 0 &&
      typeof key.keyId === 'string' && key.keyId.toLowerCase() === id &&
      key.publicJwk?.kty === 'AKP' && key.publicJwk.alg === algorithm &&
      typeof key.publicJwk.pub === 'string' && !Object.hasOwn(key.publicJwk, 'priv'))
    if (matches.length !== 1) return false
    const [key] = matches
    const { ml_dsa44, ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js')
    const verifier = algorithm === 'ML-DSA-44' ? ml_dsa44 : ml_dsa65
    const verified = verifier.verify(signature, toBeSigned, Content.base64ToBytes(key.publicJwk.pub))
    if (verified) trustedIssuer = key.issuer
    return verified
  })
  const credential: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload))
  if (!credential || typeof credential !== 'object' || Array.isArray(credential) ||
      !('iss' in credential) || typeof credential.iss !== 'string' || credential.iss !== trustedIssuer) {
    throw new Error('Card issuer does not match the trusted verification key')
  }
  return credential as Record<string, unknown> & { iss: string }
}

/** For server-owned JSON configuration. The caller must never pass configuration from a request. */
export async function verifyConfiguredPostQuantumCard(
  parts: readonly string[],
  trustedIssuerConfiguration: string | undefined,
): Promise<Readonly<{ document: Record<string, unknown>; issuer: string }>> {
  if (!trustedIssuerConfiguration) throw new Error('Card issuer trust is not configured')
  const keys: unknown = JSON.parse(trustedIssuerConfiguration)
  if (!Array.isArray(keys) || keys.length < 1 || keys.length > 128) throw new Error('Invalid card trust configuration')
  const credential = await verifyPostQuantumCardJson(parts, keys)
  return { document: readSignedCardDocument(credential.credentialSubject), issuer: credential.iss }
}
