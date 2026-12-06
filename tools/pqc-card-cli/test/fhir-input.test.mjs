// Flow contract: a verified native FHIR Bundle is returned as signed, without JSON:API projection.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { test } from 'node:test';
import { writePostQuantumCard } from '../codec.mjs';
import { verifyClinicalCard } from '../credential.mjs';
import { toFhirR4 } from '../fhir.mjs';

test('reads a signed FHIR Bundle from the same numbered QR codec', async () => {
  const key = generateKeyPairSync('ml-dsa-44');
  const keyId = Buffer.from([1, 2, 3]);
  const bundle = { resourceType: 'Bundle', type: 'collection', entry: [{ resource: { resourceType: 'Patient' } }] };
  const parts = await writePostQuantumCard({
    algorithm: 'ML-DSA-44', keyId, maxQrCharacters: 1990,
    payload: new TextEncoder().encode(JSON.stringify({ iss: 'https://example.invalid', credentialSubject: { fhirBundle: bundle } })),
    sign: bytes => sign(null, bytes, key.privateKey),
  });
  const credential = await verifyClinicalCard(parts, {
    algorithm: 'ML-DSA-44', keyId: keyId.toString('hex'), publicJwk: key.publicKey.export({ format: 'jwk' }),
  });
  assert.deepEqual(credential.credentialSubject, bundle);
  assert.deepEqual(toFhirR4(credential), bundle);
});
