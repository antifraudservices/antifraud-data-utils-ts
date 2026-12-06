#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { verifyClinicalCard } from './credential.mjs';
import { scanFile } from './scan.mjs';

const usage = 'Usage: pqc-card --key trusted-key.json [--format document|jsonapi|fhir|html] [--locale es-ES] QR.png QR.svg ...';

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      key: { type: 'string' },
      format: { type: 'string', default: 'document' },
      locale: { type: 'string', default: 'en' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log(usage);
  } else {
    if (!values.key || !positionals.length || !['document', 'jsonapi', 'fhir', 'html'].includes(values.format)) throw new Error(usage);
    const trust = JSON.parse(await readFile(values.key, 'utf8'));
    const parts = [];
    for (const input of positionals) parts.push(...await scanFile(input));
    const credential = await verifyClinicalCard(parts, trust);
    if (values.format === 'jsonapi' && !Array.isArray(credential.credentialSubject.data)) {
      throw new Error('Expected a signed JSON:API document. Use --format fhir to read a native Bundle.');
    }
    if (values.format === 'html') {
      const { vaccinationPreview } = await import('./preview.mjs');
      process.stdout.write(vaccinationPreview(credential, values.locale) + '\n');
    } else {
      const output = values.format === 'fhir'
        ? (await import('./fhir.mjs')).toFhirR4(credential)
        : credential.credentialSubject;
      process.stdout.write(JSON.stringify(output, null, 2) + '\n');
    }
  }
} catch (error) {
  process.stderr.write(`pqc-card: ${error.message}\n`);
  process.exitCode = 1;
}
