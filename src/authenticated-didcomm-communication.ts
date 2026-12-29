import {decodeProtectedHeader} from 'jose'
import {verifyPinnedJwt} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'
import {ML_KEM_JWE_RECIPIENT_ALGORITHM} from './cryptography/cryptography-service.js'
import type {MldsaPublicJwk} from './cryptography/types.js'
import {readDidCommCommunicationBatch, type CommunicationBatchEntry} from './didcomm-communication-batch.js'

/** Resolved by the receiving service from its current enrollment and route policy. */
export type RegisteredCommunicationBatchPolicy = Readonly<{
  sender: string
  recipient: string
  audience: string
  clientId: string
  messageType: string
  senderSigningKey: MldsaPublicJwk
  recipientKeyId: string
  now: number
  maximumLifetimeSeconds: number
  maximumEnvelopeBytes: number
}>

/** The receiving runtime retains the private key through its existing custody adapter. */
export type CommunicationBatchCryptography = Pick<ICryptography, 'verifyJws'> & Readonly<{
  decryptForRecipient(encrypted: string, recipientKeyId: string): Promise<Uint8Array>
}>

export type VerifiedCommunicationBatch = Readonly<{
  messageId: string
  threadId: string
  expiresAt: number
  entries: readonly CommunicationBatchEntry[]
}>

function identifier(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value === value.trim()
}

/** Authenticate the compact signed-then-encrypted profile before reading work or attachments.
 * The caller owns enrollment, replay admission, dispatch authorization and key custody.
 */
export async function openVerifiedDidCommCommunicationBatch(
  encrypted: string,
  policy: RegisteredCommunicationBatchPolicy,
  cryptography: CommunicationBatchCryptography,
): Promise<VerifiedCommunicationBatch> {
  try {
    if (![policy.sender, policy.recipient, policy.audience, policy.clientId, policy.messageType, policy.recipientKeyId].every(identifier) ||
      !Number.isSafeInteger(policy.maximumEnvelopeBytes) || policy.maximumEnvelopeBytes < 1 ||
      !Number.isSafeInteger(policy.maximumLifetimeSeconds) || policy.maximumLifetimeSeconds < 1 ||
      typeof encrypted !== 'string' || encrypted.length > policy.maximumEnvelopeBytes ||
      !/^(?:[A-Za-z0-9_-]+\.){4}[A-Za-z0-9_-]+$/u.test(encrypted)) {
      throw new TypeError('Expected a bounded compact JWE.')
    }
    const header = decodeProtectedHeader(encrypted)
    if (header.typ !== 'application/didcomm-encrypted+json' || header.cty !== 'JWS' || header.enc !== 'A256GCM' ||
      header.alg !== ML_KEM_JWE_RECIPIENT_ALGORITHM || header.kid !== policy.recipientKeyId ||
      header.crit !== undefined || header.zip !== undefined) {
      throw new TypeError('Unsupported Communication encryption header.')
    }
    const decryptedBytes = await cryptography.decryptForRecipient(encrypted, policy.recipientKeyId)
    const signed = new TextDecoder('utf-8', {fatal: true}).decode(decryptedBytes)
    const claims = await verifyPinnedJwt(signed, {keys: [policy.senderSigningKey]}, policy.sender, policy.now, {
      audience: policy.audience, allowedAlgorithms: new Set([policy.senderSigningKey.alg]), cryptography,
    })
    const {id, thid, iat, exp, to} = claims
    if (!identifier(id) || id !== claims.jti || (thid !== undefined && !identifier(thid)) ||
      claims.type !== policy.messageType || claims.client_id !== policy.clientId || claims.from !== policy.sender ||
      claims.aud !== policy.audience || !Array.isArray(to) || to.length !== 1 || to[0] !== policy.recipient ||
      typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat < 0 || typeof exp !== 'number' || !Number.isSafeInteger(exp) ||
      exp <= iat || exp - iat > policy.maximumLifetimeSeconds ||
      (claims.created_time !== undefined && claims.created_time !== iat) ||
      (claims.expires_time !== undefined && claims.expires_time !== exp)) {
      throw new TypeError('Communication scope does not match the current enrollment.')
    }
    return {messageId: id, threadId: thid ?? id, expiresAt: exp, entries: readDidCommCommunicationBatch(claims)}
  } catch {
    throw new TypeError('Invalid encrypted Communication batch.')
  }
}
