// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { assertSha3_384EvidenceContentIdMatchesDigest } from '../dist/identity-assurance/index.js'
import { digestPdfDocument, verifyPdfDocumentSignatures } from '../dist/cryptography/pdf-document-evidence.js'

test('verify the exact PDF revision against an explicit trust anchor and detect tampering', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'pdf-evidence-test-'))
  try {
    const path = (filename) => join(directory, filename)
    const run = (...args) => execFileSync('openssl', args, { stdio: 'pipe' })
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Synthetic PDF signer',
      '-keyout', path('key.pem'), '-out', path('cert.pem'), '-days', '1')
    const hole = '<' + '0'.repeat(8192) + '>'
    const head = '%PDF-1.7\n1 0 obj\n<< /Type /Sig /SubFilter /adbe.pkcs7.detached /ByteRange [0 0000000000 0000000000 0000000000] /Contents '
    const tail = ' >>\nendobj\n%%EOF\n'
    const end = head.length + hole.length
    const byteRange = [head.length, end, tail.length].map(value => String(value).padStart(10, '0'))
    let rangeIndex = 0
    const signedHeader = head.replace(/0000000000/g, () => byteRange[rangeIndex++])
    assert.equal(signedHeader.length, head.length)
    await writeFile(path('bytes'), signedHeader + tail)
    run('cms', '-sign', '-binary', '-in', path('bytes'), '-signer', path('cert.pem'),
      '-inkey', path('key.pem'), '-outform', 'DER', '-out', path('signature.der'))
    const cms = (await readFile(path('signature.der'))).toString('hex')
    assert.ok(cms.length <= 8192)
    const pdf = Buffer.from(signedHeader + '<' + cms.padEnd(8192, '0') + '>' + tail)
    const ca = await readFile(path('cert.pem'), 'utf8')
    const document = digestPdfDocument(pdf)
    assert.equal(document.algorithm, 'sha3-384')
    assert.equal(document.digest, createHash('sha3-384').update(pdf).digest('base64'))
    assertSha3_384EvidenceContentIdMatchesDigest(document.contentId, document.digest)
    const result = await verifyPdfDocumentSignatures(pdf, { trustAnchorsPem: [ca] })
    assert.equal(result.status, 'trusted-signature')
    assert.equal(result.signatures[0].revisionSize, pdf.length)
    assert.equal(result.signatures[0].revocation, 'unchecked')
    assert.equal(result.signatures[0].signerFingerprints.length, 1)

    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Unrelated synthetic trust anchor',
      '-keyout', path('other-key.pem'), '-out', path('other-cert.pem'), '-days', '1')
    const unrelated = await readFile(path('other-cert.pem'), 'utf8')
    assert.equal((await verifyPdfDocumentSignatures(pdf, { trustAnchorsPem: [unrelated] })).status, 'untrusted-certificate')
    const changed = Buffer.from(pdf)
    changed[7] = '6'.charCodeAt(0)
    assert.equal((await verifyPdfDocumentSignatures(changed, { trustAnchorsPem: [ca] })).status, 'signature-invalid')
    const laterRevision = Buffer.concat([pdf, Buffer.from('\n% later revision\n%%EOF\n')])
    assert.equal((await verifyPdfDocumentSignatures(laterRevision, { trustAnchorsPem: [ca] })).status, 'unsigned-final-revision')
    assert.equal((await verifyPdfDocumentSignatures(pdf, { trustAnchorsPem: [] })).status, 'trust-unavailable')
    const unsigned = Buffer.from('%PDF-1.7\n%%EOF\n')
    assert.equal((await verifyPdfDocumentSignatures(unsigned, { trustAnchorsPem: [ca] })).status, 'unsigned')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
