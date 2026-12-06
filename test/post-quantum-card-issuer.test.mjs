// Flow contract: a signed card must bind the payload issuer to the independently trusted key that verifies it.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import * as codec from '../dist/cryptography/index.js';

const issuer = 'https://example.invalid';
const keyId = '010203';
const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-44');
const trust = { issuer, keyId, publicJwk: publicKey.export({ format: 'jwk' }) };
const content = { issuer, document: { example: true } };
const credential = { iss: content.issuer, credentialSubject: content.document };

async function issue(payload) {
  return codec.writePostQuantumCard({
    algorithm: 'ML-DSA-44',
    keyId: Buffer.from(keyId, 'hex'),
    maxQrCharacters: 1990,
    payload: new TextEncoder().encode(JSON.stringify(payload)),
    sign: input => sign(null, input, privateKey),
  });
}

test('returns JSON once all parts, the pinned key and the payload issuer agree', async () => {
  const parts = await issue(credential);
  assert.deepEqual(await codec.verifyPostQuantumCardJson(parts, [trust]), credential);
  await assert.rejects(codec.verifyPostQuantumCardJson(parts, []), /signature/);
  await assert.rejects(codec.verifyPostQuantumCardJson(parts, [{ ...trust, keyId: '000000' }]), /signature/);
  await assert.rejects(codec.verifyPostQuantumCardJson(parts, [{ ...trust, issuer: 'https://other.invalid' }]), /issuer/);
  await assert.rejects(codec.verifyPostQuantumCardJson(parts, [trust, trust]), /signature/);
  await assert.rejects(codec.verifyPostQuantumCardJson(await issue({ iss: 12 }), [trust]), /issuer/);
});

test('reads a JSON:API resource document using independently configured issuer keys', async () => {
  const document = { data: [{ type: 'org.example.Resource', id: 'resource:0', attributes: { result: 'synthetic' } }] };
  const parts = await issue({ iss: issuer, credentialSubject: document });
  assert.deepEqual(await codec.verifyConfiguredPostQuantumCard(parts, JSON.stringify([trust])), { document, issuer });
  await assert.rejects(codec.verifyConfiguredPostQuantumCard(parts, undefined), /not configured/);
  await assert.rejects(codec.verifyConfiguredPostQuantumCard(await issue(credential), JSON.stringify([trust])), /JSON:API/);
});

test('preserves the authentic FHIR Bundle and rejects an ambiguous signed payload', async () => {
  const bundle = { resourceType: 'Bundle', type: 'collection', entry: [{ fullUrl: 'resource:0', resource: { resourceType: 'Patient' } }] };
  for (const credentialSubject of [bundle, { fhirBundle: bundle }]) {
    const parts = await issue({ iss: issuer, credentialSubject });
    assert.deepEqual(await codec.verifyConfiguredPostQuantumCard(parts, JSON.stringify([trust])), { document: bundle, issuer });
  }
  const ambiguous = await issue({ iss: issuer, credentialSubject: { fhirBundle: bundle, data: [] } });
  await assert.rejects(codec.verifyConfiguredPostQuantumCard(ambiguous, JSON.stringify([trust])), /ambiguous/i);
});
