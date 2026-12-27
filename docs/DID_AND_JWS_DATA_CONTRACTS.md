# Neutral identity and signature data contracts

`did-document` describes the key-bearing JSON-LD projection used by the engine,
with DID verification relationships and explicit public-key shapes. It follows
the [W3C DID Core vocabulary](https://www.w3.org/TR/did-core/), but is not a
schema validator, resolver, proof verifier or authorization decision.

String service endpoints and string or string-array contexts are compatibility
defaults. Generic service and context parameters let an exchange adapter model
other structured representations explicitly. Extension fields remain unknown
until a consuming adapter validates its own profile.

The cryptography entry point exports the engine's JWS signing profile based on
RFC 7515. Decoded headers require explicit algorithm and key selection; encoded
General JWS signature fields remain strings. This is a supported engine profile,
not every valid JOSE serialization. Embedded JWK import types do not enforce
public-only publication: the emitting host must validate or project the key.

These contracts contain no sector, controller policy, transport, persistence or
clinical catalog. SDK runtime layers own resolution and authenticated handling.

## Detached document proof sets

The verifier takes the exact unsigned manifest bytes and a required set of
public keys established by an external trust policy. In the independent
profile every signer signs the same manifest bytes. Presentation order
does not matter. In the ordered profile the first signer signs the exact
manifest bytes. Each later signer signs the UTF-8 encoding of a compact
JSON array with three string members, in order:

1. The domain identifier `document-countersignature-v1`.
2. The SHA3-384 content identifier of the unsigned manifest bytes.
3. The SHA3-384 content identifier of the exact ASCII compact detached JWS
   from the immediately preceding signer.

Use the existing detached RFC 7797 encoding and pinned ML-DSA verification.
The required signer sequence and all proof bodies must be available. Each
distinct public key contributes at most one proof, even if the same key has
multiple identifiers. The manifest profile supplies the file identifiers,
purpose and transaction context. The caller owns issuer trust, signature
authority, revocation, policy selection and matching original file bytes.
The QR codec carries the compact detached JWS and uses the same transport
for both proof profiles.

## Signed invoice document manifest

The invoice profile binds one supplier identity and invoice reference to a
structured UBL original, its PDF rendition and any explicitly linked
despatch, receipt or service acceptance documents. Every listed file has
its own CIDv1 raw SHA3-384 identifier. The manifest uses canonical UTF-8
JSON and its own version content identifier. The issuer signs the exact
manifest using the existing detached proof profile. The verifier takes the
organization identity and public key from a trusted source, then verifies
the complete exact document set before passing it to accounting.

A despatch, receipt or service acceptance has its own identity and may
require a separate issuer or recipient signature. Including it in the invoice
manifest proves the invoice issuer's association with that version. It does
not attest that the recipient signed or acknowledged the fulfillment record.

A receiving party can sign the separate `fulfillment-acceptance-v1`
statement. Its canonical payload binds the supplier reference, receiving
party reference, exact receipt or service acceptance reference, purpose and
SHA3-384 content identifier. A receipt can be signed before an invoice
exists. When the supplier manifest later links it, the verifier rebuilds
the acceptance payload from the verified manifest and the trusted
transaction context and rechecks the exact original bytes. The detached
proof uses the receiving party's independently authorized post-quantum
key.

For offline use, `offline-invoice-package-v2` can carry a separate
authority-signed `offline-invoice-fulfillment-trust-v1` snapshot. It binds
the exact invoice manifest version, scope, revision, validity window and
complete set of required acceptance originals and recipient keys. The
verifier uses an authority pinned outside the package. It matches each
required original and detached recipient proof and can recover a proof
from its own two QR codes. A policy requiring recipient acceptance
denies a supplier-only package. Under a supplier-only policy, the
result reports issuer verification without a recipient acceptance result.


Reconcile the source UBL reference identifiers to the manifest roles in the
accounting adapter, and apply provider-specific profile rules separately.

[JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785.html) ·
[Universal Business Language](https://docs.oasis-open.org/ubl/os-UBL-2.3/UBL-2.3.html)


## Offline issuer proof for an invoice

The proof annex carries the existing two-part detached invoice JWS. The
verifier also needs the exact canonical invoice manifest and one or more
original files. The status snapshot is a separate signed payload with
profile `offline-invoice-issuer-status-v1`. Its claims are the trust scope,
revision, issue and expiry times as epoch milliseconds, issuer reference,
active or revoked status, and public signing key. A verifier must have the
status authority key and expected scope from trusted provisioning. A QR
scan, a document or a snapshot must never set the authority key.

The policy supplies the local time, a maximum acceptable age and the
minimum accepted revision for that issuer and scope. Provisioning and
protected monotonic storage must supply that revision. The verifier rejects
expired, future-dated, stale and rolled-back snapshots, and rejects live
claims for a revoked issuer. The result reports the snapshot's issue time
as the date of its issuer status evidence. Issuer status changes after that
time require a refresh when service returns. This snapshot does not attest
the time of signing.

A valid proof with a matching PDF and absent XML reports verified originals
with a count smaller than the expected set. All signed manifest references
must have matching local bytes before a complete result is issued. Missing
files or QR parts, stale trust and an invalid proof have distinct results.
This verification checks the digital files presented to it. The printed
appearance cannot establish their byte identity.


## Offline proof for a signed agreement

The canonical `signed-agreement-manifest-v1` document binds the agreement
reference, content identifier of the exact original, signing policy and
required signer references. Each independent signer signs the same manifest.
In an ordered workflow the first signer signs the manifest. Every subsequent
signer countersigns that manifest and the immediately preceding proof.

Before going offline the verifier needs the expected agreement version
and signing policy from a trusted workflow. Each required signer has a
pinned authority for a defined trust scope, maximum snapshot age and
minimum revision. The manifest and printed proof cannot choose those
requirements. Every required signer's status envelope uses the
`offline-agreement-signer-status-v1` profile. Its issuer reference identifies
the agreement signer whose public key and status the authority attests.
Invoice issuer status uses its own profile and cannot satisfy the agreement
profile.

Collect a numbered QR pair for each signer. The pairs can be scanned in
either order. The verifier resolves the signatures to the authorized keys
and enforces the agreed cryptographic order when required. Complete
verification requires the digital original, exact canonical manifest, all
required proofs and all signed status snapshots. A positive result reports
the original and manifest identifiers, verified signers and oldest issue
time of the accepted status snapshots. It does not prove that a later
revocation has not occurred.


## Education booklet selection and issuer evidence

The booklet index is an `education-booklet-selection-v1` record containing
one subject reference and an ordered set of exact credential manifest
versions. The caller supplies the authorized subject and expected index
version. The index does not issue credentials or carry issuer authority.

Each `qualification-document-manifest-v1` record preserves the approved
qualification reference and its existing type and canonical classification.
It binds the subject and issuer to the exact PDF, structured JSON, or both.
Each issuer signs its own manifest. The booklet verifier checks both QR
parts, the signer key and the bytes of every source file. Verification of a
structured file means it is the exact version bound by this issuer's proof.
Independent proofs embedded in the original remain governed by their own
credential profiles.

The `qualification-document-status-v1` snapshot is a separate statement.
The authority signs the credential's status and issuer key under a scope
derived from the verifier's approved trust scope and that exact credential
version. It cannot be reused for another credential even when the same
school and key issued both. The verifier obtains its authority key, revision
floor and acceptable age independently of the booklet and requires an
active status. The reported time is the time of the accepted status snapshot.

A missing credential or original, an altered file, an invalid proof and
unavailable, revoked or stale status have distinct results. The booklet
is complete only when every selected credential is verified. The order of
the transported evidence does not change the published selection order.


The `offline-education-booklet-v1` attachment contains the exact signed
credential manifests, QR proof pairs, status snapshots and original bytes.
It carries the canonical selection index and its content identifier.
Binary fields use padded Base64. The decoder bounds the complete package
and original data, rejects unknown fields and enforces exact selection
membership. The recipient still supplies the approved holder, selection
version and independently pinned issuer status policy. Opening a package
does not verify it.
