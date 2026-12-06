// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import QRCode from 'qrcode';
import { scanFile } from '../scan.mjs';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const path = (name) => fileURLToPath(new URL(name, import.meta.url));
const base = [path('../cli.mjs'), '--key', path('vaccination-key.json')];
const pdf = path('vaccination.pdf');
const expected = JSON.parse(readFileSync(path('vaccination-document.json'), 'utf8'));
const read = (...args) => JSON.parse(execFileSync(process.execPath, [...base, ...args], { encoding: 'utf8' }));

test('authenticates both QR pages and prints the signed JSON:API document', () => {
  assert.deepEqual(read(pdf), expected);
});

test('projects the vaccination while retaining its date, status, lot, and references', () => {
  const bundle = read('--format', 'fhir', pdf);
  const [patient, organization, vaccination] = bundle.entry;
  const claims = expected.data[2].attributes;
  assert.equal(bundle.type, 'collection');
  assert.equal(vaccination.resource.occurrenceDateTime, claims.date);
  assert.equal(vaccination.resource.status, claims.status);
  assert.equal(vaccination.resource.lotNumber, claims['lot-number']);
  assert.equal(vaccination.resource.patient.reference, patient.fullUrl);
  assert.equal(vaccination.resource.performer[0].actor.reference, organization.fullUrl);
  assert.deepEqual(vaccination.resource.vaccineCode.coding, [{ system: 'http://hl7.org/fhir/sid/cvx', code: '113' }]);
});

test('rejects duplicate parts and returns no JSON', () => {
  const result = spawnSync(process.execPath, [...base, pdf, pdf], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /invalid QR part set/i);
});

test('accepts PNG and SVG in reverse order', async () => {
  const temp = mkdtempSync(join(tmpdir(), 'pqc-card-test-'));
  try {
    const [first, second] = await scanFile(pdf);
    const png = join(temp, 'first.png');
    const svg = join(temp, 'second.svg');
    await QRCode.toFile(png, first, { errorCorrectionLevel: 'L', scale: 6 });
    writeFileSync(svg, await QRCode.toString(second, { type: 'svg', errorCorrectionLevel: 'L' }));
    assert.deepEqual(read(svg, png), expected);
    const missing = spawnSync(process.execPath, [...base, png], { encoding: 'utf8' });
    assert.equal(missing.status, 1);
    assert.equal(missing.stdout, '');
    const alteredTrust = JSON.parse(readFileSync(path('vaccination-key.json'), 'utf8'));
    alteredTrust.keyId += '00';
    const wrongKey = join(temp, 'wrong-key.json');
    writeFileSync(wrongKey, JSON.stringify(alteredTrust));
    const rejected = spawnSync(process.execPath, [base[0], '--key', wrongKey, svg, png], { encoding: 'utf8' });
    assert.equal(rejected.status, 1);
    assert.equal(rejected.stdout, '');
    assert.match(rejected.stderr, /signature/i);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});

test('exports a Spanish preview with the English vaccine name and signed claims in a dialog', () => {
  const html = execFileSync(process.execPath, [...base, '--format', 'html', '--locale', 'es-ES', pdf], { encoding: 'utf8' });
  assert.match(html, /Tétanos y difteria.*Tetanus and diphtheria/);
  assert.match(html, /6 de diciembre de 2026/);
  assert.match(html, /CVX 113/);
  assert.match(html, /<dialog/);
  assert.match(html, /&quot;lot-number&quot;: &quot;DEMO&quot;/);
});
