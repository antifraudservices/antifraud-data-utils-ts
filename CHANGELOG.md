# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

## 0.11.0 - 2027-01-02

- Decode downloadable employment evidence packages while preserving exact attestation bytes and independent trust policy.

- Verify selected employer-signed employment periods for one holder using detached two-part proofs and fresh, version-bound status. Return employer and dates without exposing private evidence or granting workforce access.

- Resolve organization identity channels from verified legal jurisdiction and an approved map, with independent mainland China routing and no implicit fallback.

## 0.10.0 - 2026-12-29

- Build claims-first JSON:API lifecycle signals for a committed public revision. Verify the exact signed bytes against the receiving service's admitted sender key and subscription scope, and check that the exact requested revision and its current head remain public before projection.

## 0.9.0 - 2026-12-29

- Evaluate private publication readback against the current and selected versions, the verified publisher scope and the reader's current organization audience.

- Open a bounded encrypted Communication batch through a receiver-owned custody adapter and verify the signed sender, client, audience, recipient, message ID and expiry before resolving its entries.

- Read a JSON:API Communication batch with exact top-level DIDComm attachment bindings. Preserve calendar bytes or a governed file link, and resolve a separate inline operation document before dispatch.

- Align the workspace gate and CI with Node.js 26.15.1.

- Add a claims-first JSON:API publication contract with revision and withdrawal checks, scoped audiences and a public Schema.org projection.

## 0.8.0 - 2026-12-28

- Decode canonical qualification manifests without rewriting signed bytes.

- Encode and decode bounded offline agreement exports without embedding the
  verifier’s independently provisioned trust policy.

- Verify offline recipient acceptance using a separately pinned authority,
  the exact invoice policy and each required original.

- Define detached recipient acceptance for exact receipt and service
  acceptance originals, with independent counterparty and key validation.

- Decode a bounded exported education booklet with exact version membership
  and provision issuer trust separately from the downloaded file.

- Verify a holder-selected education booklet against exact credential
  manifests, local originals and version-bound issuer status.

- Verify multiple detached agreement signatures offline against the exact
  original, the expected version and each required signer’s current saved
  status. Support independent signing and ordered countersignatures.

- Decode a bounded portable invoice package for offline verification against
  independently provisioned issuer status trust.

- Verify paired invoice proof codes against exact local originals and a signed
  issuer status snapshot. Distinguish verified local originals from a complete
  invoice evidence set.

- Bind and verify an issuer-signed invoice document manifest covering exact
  UBL, PDF and linked fulfillment originals using the shared detached proof
  and content identifier profiles.

- Verify independent and ordered sets of detached post-quantum document
  proofs. Bind each countersignature to the exact unsigned manifest and
  the immediately preceding compact JWS using the shared content identifiers.

## 0.7.0 - 2026-12-15

- Plan versioned booking decisions and check exact slot ownership across sectors. Providers can distinguish stale requests, confirmed readback and capacity changes before persisting a decision.

- Share booking decision and capacity policies across service sectors, including cancellation, rescheduling eligibility and completed capacity.

- Export shared dataset purposes for standalone reports and digital twins using the existing `report` and `twin` wire values.

## 0.6.0 - 2026-12-06

- Accept verified FHIR R4 Bundles alongside JSON:API documents in the PQC verifier and standalone CLI.

- Verify numbered post-quantum cards against independently configured issuer keys and bind the signed issuer to the verifying key.

- Encode and verify ML-DSA COSE Sign1 cards using zlib, Base45 and numbered QR parts.
- Add a standalone Node CLI that verifies multipart QR images or PDFs and exports
  JSON:API, FHIR R4 for the vaccination profile, or a localized HTML preview.

## 0.5.1 - 2026-12-05

- Add ISCO-08 group 5321, Health Care Assistants, to the cross-sector occupation catalogue.

## 0.5.0 - 2026-12-04

- Let callers select an explicit signature policy for a pinned JWT profile,
  including ES256K where required. Default JWT and detached signature policies
  retain their existing algorithms.

- Expose a server-side helper for exact PDF digests and detached CMS
  signature verification against explicit trust anchors. Use exact-byte
  SHA3-384 and CIDv1 for the document identity. Record revision
  coverage and unchecked revocation independently.

- Suggest ICAO Doc 9303 section 6.A Latin name spellings and validate listed
  alternatives. Normalize manually transcribed A–Z names without changing
  their verification status.

## 0.4.6 - 2026-11-22

- Select explicitly reviewed age thresholds for one person without requiring
  an adult-threshold result outside the EU Proof of Age mdoc profile.

- Project authorized age evidence into the EU Proof of Age mdoc data model.
  Require the holder's exact threshold results and publish only age booleans.

## 0.4.5 - 2026-11-20

- Prepare Ocean dataset publications from Schema.org and linked catalogue
  services. Restore original v4/v5 DDO JSON from the privately retained source.
- Project Ocean DDO v4 and v5 public dataset metadata and related data services
  into catalogue entries. Build JSON:API primary documents for DIDComm bodies.

## 0.4.4 - 2026-11-20

- Keep public offerings distinct by publisher, resource type and ID.
- Convert homogeneous Schema.org JSON:API documents and published listings to
  the same editable draft format, with shared publication-field validation.

## 0.4.3

- Add strict public Product/Service/application catalogue projections, grouped
  territorial seller offers, optional country/subdivision search and explicit
  Schema.org exchange output. Separate Demo feeds and reject private evidence
  fields; discovery establishes no admission, authority or device capability.
- Validate JSON:API offering submissions against the publisher, sector and
  mode supplied by the host while preserving territorial sellers and billing.

- Add separate public JOSE EC/X25519/ML-KEM agreement-key contracts and
  defaulted DID-document key generics. Keep the existing signing-engine
  `PublicJwk` union unchanged. Share the RFC 8037 public X25519 sample,
  standard ECDH metadata variants and malformed agreement probes.

## 0.4.2

- Complete shared key-material rejection, public metadata, canonical URL and
  explicit loopback-capability fixtures before publication. Preserve the
  original sealed preparation archive as separate evidence.

- Add typed, reusable DID-document test fixtures with public EC and ML-KEM
  samples, independent document copies and named adversarial JSON/transport
  probes. Positive fixtures reuse the existing DID and public-key contracts;
  invalid vectors remain `unknown` for consumer validation.

## 0.4.1

- Add neutral ISCO-08 occupations for pharmacists (2262) and pharmaceutical
  technicians and assistants (3213). Office administration continues to reuse
  General Office Clerks (4110); occupation metadata grants no permissions.

## 0.4.0

- Preserve exact signed text bytes in general JWE envelopes, including compressed
  envelopes, using the same public payload contract as compact JWE. Recipient
  isolation and nested signature verification remain unchanged.

- Own neutral Gaia-X credential/media contracts, Schema.org-to-credential draft
  projections and the shared Gateway/SDK verification submission/result types.
  Draft construction does not grant trust or replace signed result verification.

- Add the neutral `clearing-house` entry point for pinned JWT and detached JWS
  verification, including injected ML-DSA engines, canonical request digests,
  signed receipt bindings and caller-owned tenant/verifier trust validation.
- Reject unsupported algorithms and extensions, private or ambiguous pinned
  keys, expired or mismatched JWTs, stale receipt nonces and altered requested
  bindings. Transport, replay custody and domain policy remain application-owned.

## 0.3.4

- Remove executable predecessor imports from the package tests and its
  development manifest. Retain synthetic, source-hashed recorded identity,
  credential and cryptographic vectors, cross-implementation decrypt evidence
  and ciphertext/AAD tamper checks. Preserve the existing wire profile and
  document its wrap-object ordering difference without changing cryptography.
  Guard production, tests, tools and the complete dependency graph against
  frozen client dependencies.

- Add product-neutral public-registry search contracts, exact private identifier
  matching, accent-insensitive address/locality filters and bounded nearest-first
  radius searches over reviewed geographic coordinates. Discovery never grants
  organization membership or service capabilities.

- Add a neutral case/whitespace comparison key with explicit nullish handling
  and non-string rejection, preserving punctuation and accent distinctions.

- Add immutable cross-sector identifier-input tags and their public literal
  union. The tags do not normalize, hash, verify or authorize identifier inputs.

## 0.3.3

- Accept the neutral credential consumer profile in existing organization
  canonicalizers while preserving their marker checks and proof-free transcript
  bytes; complete credential and authority validation remain caller-owned.

- Recognize the existing trimmed RFC 9278 SHA-256 thumbprint URI syntax without
  coercion, digest verification or an assertion of key ownership.

## 0.3.2

- Extract the existing opaque actor component from bare-host and tenant employee
  DIDs without changing actor bytes or treating extraction as authority,
  role validation or contact-hash reversal.

## 0.3.1

- Add nine immutable canonical Schema.org Organization class IRIs and their
  literal union through the root and `schema-org-types` entry. Keep sectors,
  presentation labels and eligibility policy outside the neutral catalog.

- Own neutral public JWK SHA-256 thumbprints and RFC9278 URI framing, preserving
  EC/RSA/OKP and the established AKP public-member wire profiles.

- Own opaque public alias splitting and controller/telephone exchange alias
  normalization while preserving strict contact validation and existing actor
  hash bytes. Reject unsupported object coercion and accessor/inherited array
  entries without claiming contact possession or authorization.

- Add a neutral fixed DAG-JSON/SHA2-256 CIDv1 encoding primitive that validates
  and hashes exact caller-supplied UTF-8 bytes. Preserve the existing raw/SHA3
  profiles and leave semantic canonicalization with the owning caller.

## 0.3.0

- Align repository instructions and CI with the approved Node.js 26.13.0
  workspace runtime while retaining the package consumer compatibility range.

- Export the existing cross-sector identity-governance kind tags and a strict
  non-coercing validator. These tags do not establish occupation or authority.

- Share the existing submitted document-review method codes across identity
  evidence consumers. A selected review method remains separate from trusted
  verification, authorization and credential signing.

- Own the neutral record identity, exact-field query input and four-method vault
  repository contracts without depending on a product SDK. Preserve public
  shapes while leaving storage adapters, scoped authorization, transactions and
  any future protected-index query dialect with their explicit owners.
- Parse unverified raw JSON, compact payloads and plain credential/presentation
  objects through explicit neutral helpers. Reject malformed encodings and
  inherited/accessor containers without adding issuer, signature or role policy;
  keep nested data unknown and preserve valid serialized payloads.
- Own the supported neutral credential/proof and JWT-presentation data profiles,
  preserving current context/base-type identities and typed sector subjects.
  Keep unvalidated subject/evidence data unknown and distinguish these profiles
  from complete standards support, encoded tokens and verified authority.
- Recognize stable actor identifier string syntax without coercing objects or
  claiming digest validation or actor authority. Keep false string branches
  usable through a boolean result.
- Expose a typed plaintext DIDComm envelope, the existing attachment consumer
  profile and plaintext media type. Reuse immutable binary attachment outputs;
  keep business bodies and message verification separate from data projection.
- Add the neutral Offer, Order and IndividualProduct flat claim fields actually
  consumed by current hosting/order and product-search flows. Preserve indexed
  wire identities and keep pricing, payments and licensing policy caller-owned.
- Own neutral person, organization, action, place and service flat claim catalogs
  without changing existing public-catalog identifier values. Keep containing
  identifier references explicit and retain identity-assurance mapper keys.
- Expose the registration metadata subset, explicit device extensions, registered
  JWT members and constrained client access-token profile needed by current
  consumers. Compile public positive and negative fixtures; these data contracts
  do not implement authentication, validation or sector authorization.
- Include the registered embedded JWK parameter in decoded JWE header contracts,
  preserving the distinction between key import data and public-key validation.
- Own neutral DID key-relationship and engine JWS serialization contracts. Keep
  encoded signature fields distinct from decoded headers, support explicit
  structured service endpoint types, and leave resolution and trust to callers.
- Read ISCO codes from explicit `system|code` tokens and native Coding-shaped
  data, rejecting unknown systems, malformed codes and inherited fields.
  Prove public alias-predicate typing in both matching and nonmatching branches.
- Recognize the HL7-endorsed ISCO-08 OID URI, the WHO SMART Base system URI,
  and existing compact/reverse-DNS aliases through an exact identifier guard.
  Keep their profile-specific provenance explicit; no authority or occupation
  membership is inferred from an identifier match.
- Expose the stateless cryptography engine contract, required public-key
  parameter shapes, generic JOSE import keys and raw AES-GCM component types.
  Keep private-key custody with the caller and distinguish raw bytes from
  encoded envelopes. Compile an external consumer through the public subpath.
  Include the caller-owned ML-DSA signing-key byte shape alongside ML-KEM keys.

- Add independent strict multibase base58btc decoding and full UUID
  normalization for neutral identity consumers. Preserve leading zero bytes
  and reject malformed or incorrectly sized encoded identities.

- Own host-only authority DID normalization and the standard service category
  claim used by neutral organization verification contracts.

- Expose independent base58btc, hexadecimal, SHA3 multihash and raw CIDv1
  primitives for neutral identity/evidence consumers. Preserve leading zeroes
  and distinguish multihashes from CID envelopes.

- Own the shared ISCO-08 occupation catalog for health, education, legal and
  administrative consumers. Export immutable standard codings and exact-code
  lookup without sector eligibility, permission decisions or FHIR dependencies.
- Validate the catalog with the complete 79-test package suite.

## 0.2.0 - 2026-11-08

- Group the additive contact identity and reviewed organization credential
  APIs in one minor release. Source validation passes all 75 serial package
  tests and the consuming Node SDK's 67 tests with real-format employee UUID
  fixtures. These checks do not establish completed portal/gateway lifecycle
  acceptance; registry publication is verified separately.

- Add contact-aware reviewed organization admission/domain credential drafts
  and the existing proof-free canonicalization contract. Preserve normalized
  email JSON/signing payloads while projecting a phone controller as telephone
  and retaining stable actor hashes for both parties. Ambiguous contacts fail;
  occupation and controller authority values come from the caller's governed
  policy. Draft construction does not verify a signature, approve admission,
  call ICA or complete gateway/SDK phone enrollment.
- Reviewed credential validation on Node 26.13.0: 9 focused cases, all 75
  package cases without skips and typechecking pass. Email admission/domain
  JSON and proof-free payload bytes match the published predecessor; fully
  phone-only and independently selected party contacts remain distinct.

- Add the product-neutral `organization-identity` entry point for explicit
  email/phone contact normalization, the existing SHA3-256 stable actor URN
  and the existing organization employee DID with a separate role/device.
  Preserve normalized email identity bytes and the established phone actor
  representation; reject malformed or wrong-channel contacts. These data
  operations grant no account, organization, employee or licence authority.
- Port the compatibility algorithm without a runtime dependency on frozen
  common utilities; the published predecessor is a development-only test
  oracle. Reuse one internal base58btc encoder for actor hashes, evidence
  CIDs and DIDComm attachments. Complete phone-only admission/enrollment
  remains a separate consumer and gateway migration.
- Keep test files serial by default. On Node 26.13.0, the focused identity and
  evidence/attachment cases pass (22 tests), the complete package suite passes
  (66 tests, no skips), and typechecking passes. The subsequent cumulative
  credential/identity matrix passes 75 tests without skips.

## 0.1.11 - 2026-11-06

- Clean generated output before every build so renamed ADC modules cannot ship
  stale Smart Data Card artifacts.

- Add the neutral organization/service conversation event emitted after an
  authorized EHR, CMS or other authoritative service updates a subject index.
  The event carries governed HTTPS references only; it grants no access and
  does not copy authoritative data into the index or UI.
- Extract the domain-neutral `pqc:/` transport for RFC 7797 detached ML-DSA
  proofs, including deterministic numeric multi-QR encoding. The external
  signed payload remains separate and may be a health credential or an
  Antifraud JSON:API/Schema.org credential.
- Add the versioned non-health Antifraud Data Card profile and `afdc:/` transport.
  Its VC subject is one canonical JSON:API primary document with Schema.org
  resources; it never uses or masquerades as the SHC `fhirBundle` profile.

## 0.1.10 - 2026-10-21

- Add the Schema.org-first public organization service catalog: explicit
  Organization, department, Place and Service publication; flat claims; a DCAT
  discovery descriptor; and fail-closed cache refresh, withdrawal and rollback
  decisions. FHIR projection and scheduling remain outside this contract.

## 0.1.9 - 2026-10-19

- Add the governed qualification-classification reference so portals and BFFs
  preserve canonical system, version, concept URI and code independently from
  localized presentation labels.

## 0.1.8 - 2026-10-18

- Add the canonical synthetic social-publication manifest digest and Demo
  record. Public content must reproduce the signed SHA3-384 manifest, the
  managed-wallet proof must already be verified with ML-DSA-65, and the
  receipt remains explicitly bound to the simulated in-memory Fabric adapter.
- Add the browser-neutral CIDv1 raw SHA3-384 builder for an already-computed
  48-byte evidence digest so BFFs and services do not duplicate multicodec or
  base58btc construction.

## 0.1.7 - 2026-10-18

- Add the canonical verified managed-signature proof projection. Manifest,
  operation, signer, relying party, purpose, algorithm and verification method
  are copied from the immutable request rather than accepted from wallet output.
- Reject unverified, malformed, out-of-lifetime or authority-overriding proof
  material and harden the ciphertext-tampering test so it always changes a
  decoded byte rather than optional base64 padding bits.

## 0.1.6 - 2026-10-18

- Add the canonical managed-signature request state, local user-presence method,
  ML-DSA-65 actor-signing key and immutable manifest-binding contracts.
- Build pending requests from a browser-controlled manifest draft and separate
  trusted backend context for user, registered device, relying party, purpose,
  signer and verification method; reject browser-authored authority.
- Export one reusable synthetic signing-request fixture for SDK, gateway and
  portal journey tests.

## 0.1.5 - 2026-10-18

- Migrate the reviewed stateless `gdc-common-utils-ts` cryptography profile so
  Antifraud SDKs can share ML-KEM-768 key generation, random AES-256-GCM
  content keys, HKDF-derived per-recipient key encryption keys and the
  `gdc-mlkem-cek-wrap-v1` JWE envelope without duplicating algorithms.
- Export ML-DSA-44/65/87 byte and JWS signing/verification primitives while
  leaving all private-key custody, persistence and user-presence authorization
  to the calling managed wallet or KMS.
- Prove bidirectional JWE compatibility with `gdc-common-utils-ts@2.9.30`, PDF
  byte confidentiality, authenticated tamper rejection and ML-DSA-65 changed-
  payload rejection.

## 0.1.4 - 2026-10-18

- Add product-neutral DIDComm binary-attachment contracts for inline base64 and
  protected `links + multihash` delivery without changing the canonical
  Schema.org `DigitalDocument`/`MediaObject` business graph.
- Prove exact byte round-trip for a minimal synthetic PDF and reject empty or
  incomplete attachments. No FHIR `DocumentReference` is introduced.

## 0.1.3 - 2026-10-17

- Export one product-neutral confidential-document fixture so gateways, SDKs
  and portals reuse the same valid CIDv1 raw SHA3-384 attachment instead of
  duplicating governed wire examples.

## 0.1.2 - 2026-10-17

- Add the canonical strict JSON:API graph for Schema.org `DigitalDocument`
  manifests, component documents and their encoded `MediaObject` resources.
- Require complete CIDv1 raw SHA3-384 content identifiers under
  `PropertyValue.propertyID` and `value`, with digest matching, unique resource
  identifiers and no embedded document bytes.
- Normalize the historical `identifier.additionalType` input convention while
  emitting only canonical `identifier.propertyID`, and reject conflicting
  legacy and canonical profiles.
- Export reusable CID-to-digest validation for downstream confidential-document
  boundaries.

## 0.1.1 - 2026-10-17

- Add the canonical credential-issuance request, lifecycle, receipt wire
  conversion and synthetic fixture shared by SDK Core, SDK Node and ICA.
- Add a validated, product-neutral flat-claim projection for subject identity,
  subject relationships and age-over evidence targets.
- Publish the canonical flat-claim name that binds an evidence target to its
  verification check, so consumers do not invent product-local claim names.

### Added

- Product-neutral identity verification and attestation capabilities.
- Governed Schema.org-to-OpenID identity claim mappings.
- Conflict-safe conversion between flat claims and OIDC4IDA verified claims.
- JSON Schema 2020-12 contract for verified claims and evidence.
- Normative identity verification and attestation contract.
- Claim-to-proof bindings with multiple proof references and privacy-preserving
  age-over predicates.
- Controller-governed workforce evidence statements requiring an authenticated
  assignment, active group membership, reusable group authorization and exact
  capability, without employee-specific Consent.
- Non-authorizing invitation proposals for optional department and groups, plus
  Communication-required assignment-change notices.
- Employer attestations for employee identity and qualifications, organization
  resolution by legal identifier and jurisdiction, and multiple issuer proofs
  for one claim.
- Form-ready JSON Schema that excludes raw evidence documents and marks
  server-derived actor and authorization fields read-only.
- Home-tenant-first Clearing House selection with explicit federation trust
  for employer and index-provider sources.
- Explicit separation between EUDI PID data elements and OpenID Identity
  Assurance claim names.
- Neutral professional-qualification contracts using Schema.org flat claims,
  independent employer, issuer and professional-body proofs, derived trust
  badges and privacy-minimized ledger anchors.
- Document the DC4EU education and medical credential catalogue, including
  EUHED, Doctor ID, professional suitability, medical training, authority
  separation and draft-schema interoperability risks.
- Extend digest-bound OpenID Identity Assurance attachment references with
  negotiated SHA3-384 and validated CIDv1 raw multibase identifiers.
- Add product-neutral subject, relationship and configurable age-over evidence
  targets while reserving `age_over_18` as the EUDI PID projection.
- Add canonical Schema.org `MediaObject` flat claims and projection for
  protected evidence artifacts identified by CIDv1(raw, SHA3-384).
- Document the education administrative-assistant journey and its real local
  user-interface acceptance requirements.
