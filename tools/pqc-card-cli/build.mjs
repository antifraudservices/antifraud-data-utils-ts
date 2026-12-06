import { copyFile } from 'node:fs/promises';

// Package the same generated codec as the library for an independent CLI installation.
await copyFile(new URL('../../dist/cryptography/post-quantum-card-qr.js', import.meta.url),
  new URL('./codec.mjs', import.meta.url));

await copyFile(new URL('../../dist/cryptography/post-quantum-card-document.js', import.meta.url),
  new URL('./card-document.mjs', import.meta.url));
