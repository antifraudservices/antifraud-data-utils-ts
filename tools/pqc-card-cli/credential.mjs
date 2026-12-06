import { createPublicKey, verify } from 'node:crypto';
import { readSignedCardDocument } from './card-document.mjs';
import { readPostQuantumCard } from './codec.mjs';

export async function verifyClinicalCard(parts, trust) {
  if (!trust || !/^(?:[0-9a-f]{2})+$/i.test(trust.keyId) ||
      !['ML-DSA-44', 'ML-DSA-65'].includes(trust.algorithm) ||
      trust.publicJwk?.alg !== trust.algorithm || trust.publicJwk?.kty !== 'AKP' ||
      'priv' in trust.publicJwk) {
    throw new Error('Expected an ML-DSA public verification key with a hexadecimal key ID');
  }
  const publicKey = createPublicKey({ key: trust.publicJwk, format: 'jwk' });
  const trustedKeyId = Buffer.from(trust.keyId, 'hex');
  const bytes = await readPostQuantumCard(parts, ({ algorithm, keyId, toBeSigned, signature }) =>
    algorithm === trust.algorithm && trustedKeyId.equals(keyId) && verify(null, toBeSigned, publicKey, signature));
  const credential = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (typeof credential?.iss !== 'string' || (trust.issuer && credential.iss !== trust.issuer)) {
    throw new Error('Card issuer does not match the trusted verification key');
  }
  return { ...credential, credentialSubject: readSignedCardDocument(credential.credentialSubject) };
}
