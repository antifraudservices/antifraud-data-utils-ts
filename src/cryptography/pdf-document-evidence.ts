import { execFile } from 'node:child_process'
import { createHash, X509Certificate } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { buildSha3_384EvidenceContentIdFromDigest } from '../identity-assurance/identity-evidence.js'

const run = promisify(execFile)
const maxPdfSize = 25 * 1024 * 1024
const maxSignatures = 16

export type PdfDocumentDigest = Readonly<{
  algorithm: 'sha3-384'
  digest: string
  contentId: string
  byteLength: number
}>
export type PdfSignatureTrust = Readonly<{ trustAnchorsPem: readonly string[] }>
export type PdfVerifiedRevision = Readonly<{
  revisionSize: number
  signedBytesDigest: string
  signerFingerprints: readonly string[]
  revocation: 'unchecked'
}>
export type PdfDocumentVerification = Readonly<{
  document: PdfDocumentDigest
  status: 'trusted-signature' | 'unsigned' | 'unsigned-final-revision' | 'malformed-signature'
    | 'signature-invalid' | 'trust-unavailable' | 'untrusted-certificate' | 'verifier-unavailable'
  signatures: readonly PdfVerifiedRevision[]
}>

type Signature = Readonly<{
  firstLength: number
  secondStart: number
  revisionSize: number
  cms: Buffer
}>

/** CIDv1(raw, SHA3-384) over the exact file received. */
export function digestPdfDocument(pdf: Uint8Array): PdfDocumentDigest {
  if (pdf.byteLength > maxPdfSize || Buffer.from(pdf.subarray(0, 5)).toString('ascii') !== '%PDF-') {
    throw new TypeError('Invalid or oversized PDF input')
  }
  const digest = digestBytes(pdf)
  return {
    algorithm: 'sha3-384',
    digest: digest.toString('base64'),
    contentId: buildSha3_384EvidenceContentIdFromDigest(digest),
    byteLength: pdf.byteLength,
  }
}

function digestBytes(bytes: Uint8Array): Buffer {
  return createHash('sha3-384').update(bytes).digest()
}

function extractDetachedSignatures(pdf: Buffer): Signature[] {
  const source = pdf.toString('latin1')
  const signatures: Signature[] = []
  const ranges = /\/ByteRange\s*\[([^\]]{0,128})\]/g
  for (const match of source.matchAll(ranges)) {
    if (signatures.length >= maxSignatures) throw new TypeError('Too many PDF signatures')
    const fields = match[1].trim().split(/\s+/)
    const [start, firstLength, secondStart, secondLength] = fields.map(Number)
    const revisionSize = secondStart + secondLength
    if (fields.length !== 4 || !fields.every(field => /^\d{1,12}$/.test(field)) ||
        start !== 0 || firstLength < 5 || secondStart <= firstLength ||
        secondLength < 1 || revisionSize > pdf.length || secondStart - firstLength > 1024 * 1024) {
      throw new TypeError('Invalid PDF signature byte range')
    }
    if ((match.index < secondStart && match.index + match[0].length > firstLength) ||
        match.index + match[0].length > revisionSize ||
        !/\/Contents\s*$/.test(source.slice(Math.max(0, firstLength - 32), firstLength))) {
      throw new TypeError('PDF signature range does not cover its declaration')
    }
    const contents = /^<([0-9a-fA-F\s]+)>$/.exec(source.slice(firstLength, secondStart))
    const hex = contents?.[1].replace(/\s/g, '')
    if (!hex || hex.length % 2 !== 0) throw new TypeError('Invalid detached PDF signature contents')
    const cms = readDerWithPadding(Buffer.from(hex, 'hex'))
    signatures.push({ cms, firstLength, secondStart, revisionSize })
  }
  return signatures.sort((left, right) => left.revisionSize - right.revisionSize)
}

function readDerWithPadding(bytes: Buffer): Buffer {
  if (bytes.length < 2 || bytes[0] !== 0x30) throw new TypeError('Missing CMS sequence')
  const lengthOctet = bytes[1]
  let headerLength = 2
  let bodyLength = lengthOctet
  if (lengthOctet > 0x7f) {
    const lengthSize = lengthOctet & 0x7f
    if (lengthSize < 1 || lengthSize > 4 || bytes.length < 2 + lengthSize) {
      throw new TypeError('Invalid CMS sequence length')
    }
    headerLength += lengthSize
    bodyLength = bytes.readUIntBE(2, lengthSize)
  }
  const end = headerLength + bodyLength
  if (end > bytes.length || bytes.subarray(end).some(value => value !== 0)) {
    throw new TypeError('Invalid CMS signature padding')
  }
  return bytes.subarray(0, end)
}

function opensslUnavailable(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  const detail = error as NodeJS.ErrnoException & { killed?: boolean }
  return typeof detail.code === 'string' || detail.killed === true
}

/**
 * Checks detached CMS integrity and certificate chains against caller-configured roots.
 * Revocation, qualified timestamps, legal signing authority, and PDF rendering semantics
 * require independent checks. A final revision is signed only when the range ends at EOF.
 */
export async function verifyPdfDocumentSignatures(
  input: Uint8Array,
  trust: PdfSignatureTrust,
): Promise<PdfDocumentVerification> {
  const document = digestPdfDocument(input)
  const pdf = Buffer.from(input)
  const signatures: PdfVerifiedRevision[] = []
  const result = (status: PdfDocumentVerification['status']): PdfDocumentVerification => ({ document, signatures, status })
  let detached: Signature[]
  try {
    detached = extractDetachedSignatures(pdf)
  } catch {
    return result('malformed-signature')
  }
  if (!detached.length) return result(pdf.includes('/ByteRange') ? 'malformed-signature' : 'unsigned')
  if (!trust.trustAnchorsPem.length) return result('trust-unavailable')

  const anchors = trust.trustAnchorsPem.map(pem => new X509Certificate(pem).toString())
  const directory = await mkdtemp(join(tmpdir(), 'pdf-verification-'))
  const path = (name: string) => join(directory, name)
  try {
    await writeFile(path('roots.pem'), anchors.join('\n'), { mode: 0o600 })
    const options = { timeout: 15_000, maxBuffer: 1024 * 1024, windowsHide: true }
    for (const signature of detached) {
      const signedBytes = Buffer.concat([
        pdf.subarray(0, signature.firstLength),
        pdf.subarray(signature.secondStart, signature.revisionSize),
      ])
      await writeFile(path('signature.der'), signature.cms, { mode: 0o600 })
      await writeFile(path('signed-data.bin'), signedBytes, { mode: 0o600 })
      const verify = [
        'cms', '-verify', '-binary', '-inform', 'DER', '-in', path('signature.der'),
        '-content', path('signed-data.bin'), '-out', path('verified.bin'),
      ]
      try {
        await run('openssl', [...verify, '-noverify'], options)
        if (!(await readFile(path('verified.bin'))).equals(signedBytes)) return result('signature-invalid')
      } catch (error) {
        return result(opensslUnavailable(error) ? 'verifier-unavailable' : 'signature-invalid')
      }
      try {
        await run('openssl', [
          ...verify, '-CAfile', path('roots.pem'), '-no-CApath', '-no-CAstore', '-purpose', 'any',
          '-signer', path('signers.pem'),
        ], options)
      } catch (error) {
        return result(opensslUnavailable(error) ? 'verifier-unavailable' : 'untrusted-certificate')
      }
      const pem = await readFile(path('signers.pem'), 'utf8')
      const certificates = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)
      if (!certificates?.length) return result('malformed-signature')
      signatures.push({
        revisionSize: signature.revisionSize,
        signedBytesDigest: digestBytes(signedBytes).toString('base64'),
        signerFingerprints: certificates.map(cert => new X509Certificate(cert).fingerprint256),
        revocation: 'unchecked',
      })
    }
    return result(signatures.at(-1)?.revisionSize === pdf.length ? 'trusted-signature' : 'unsigned-final-revision')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}
