import { createPublicKey, verify } from 'node:crypto';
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
  const data = credential?.credentialSubject?.data;
  if (typeof credential?.iss !== 'string' || !Array.isArray(data) || data.length === 0 ||
      data.some((entry) => !entry || typeof entry.type !== 'string' || typeof entry.id !== 'string' ||
        !entry.attributes || typeof entry.attributes !== 'object' || Array.isArray(entry.attributes))) {
    throw new Error('Expected a signed credential containing a JSON:API document');
  }
  return credential;
}
