# Schema.org documents delivered with DIDComm attachments

## Use-case boundary

Antifraud is Schema.org-native. A governed document is a `DigitalDocument` and
its concrete file encoding is a `MediaObject`. It is not a FHIR resource and it
must never be serialized, stored, searched or displayed as `DocumentReference`.

DIDComm is the authenticated and encrypted transport. Its `attachments[]`
array can carry PDF, spreadsheet, word-processing, image, video or any other
media type allowed by policy. Transport does not change the Schema.org type of
the business record.

## Two transport forms

For a bounded file, `buildDidCommInlineBinaryAttachment` emits:

```json
{
  "id": "urn:attachment:example",
  "media_type": "application/pdf",
  "byte_count": 123,
  "data": { "base64": "...base64url..." }
}
```

For a confidential file already described by a governed `MediaObject`,
`buildDidCommLinkedBinaryAttachment` emits an authorized URL and a multibase
multihash:

```json
{
  "id": "urn:attachment:example",
  "media_type": "application/pdf",
  "byte_count": 123,
  "data": {
    "links": ["https://protected.example/objects/example"],
    "hash": "z..."
  }
}
```

The linked attachment hash is the multihash carried inside the canonical
CIDv1; it is not the complete CID. The `MediaObject.identifier.value` retains
the complete CIDv1 value.

## Minimal PDF proof

`test/didcomm-binary-attachment.test.mjs` constructs a minimal synthetic PDF,
places its exact bytes in a DIDComm inline attachment, decodes the base64url
payload and verifies the original bytes, `%PDF-1.4` header and `%%EOF` marker.
The same suite proves protected-reference delivery from the canonical
`SyntheticConfidentialDocumentFixture` and rejects empty or incomplete input.

## Communication batches

`readDidCommCommunicationBatch` reads a message after the calling transport
has authenticated and decrypted it. `body.data[]` contains one or more
uniquely identified JSON:API `Communication` resources. A Communication can
carry text in `meta.claims`. Its `relationships.attachments.data` contains
`{ "type": "Attachment", "id": "…" }` identifiers for its files. Each
identifier resolves to one entry in the message's top-level `attachments[]`.
An iCalendar file uses `text/calendar` and the same inline or governed link
representation as any other document type.

For index work, `relationships.operationDocument.data` identifies an inline
`application/vnd.api+json` attachment with a JSON primary document in
`data.json`. Each entry in the inner document identifies its target and
specifies a `meta.request` with a logical `method` and a named `operation`.
The receiving dispatcher owns the permitted names and methods. It resolves
targets from the current assignment and policy. An entry cannot supply an
HTTP URL to dispatch its operation.

The reader resolves the complete batch before returning entries. It rejects
missing, duplicate, shared and unreferenced attachments, including attempts
to substitute an operation document for a file. The caller verifies file
digests and approved links, authorizes dispatch and enforces read or write
permissions. The reader does not fetch links or execute work.

[JSON:API 1.1 relationships](https://jsonapi.org/format/#document-resource-object-relationships)
and [DIDComm attachments](https://identity.foundation/didcomm-messaging/spec/v2.1/#attachments)
define the two container formats. The Communication and work conventions
above are the application profile for these containers.

### Authenticated opening for a registered client

`openVerifiedDidCommCommunicationBatch` handles the registered compact
JOSE profile. The service supplies the current enrollment, including the
sender's pinned ML-DSA public key and the permitted client and audience.
It supplies only the recipient's key identifier to the reader. The custody
adapter decrypts for that recipient and keeps private material in its own
boundary. The reader checks the bounded encryption envelope before asking
the adapter to decrypt and requires a compact signed message inside.

The verified message must match the enrolled sender, recipient, client,
audience and message type. The signed message identifier and JWT identifier
must match. The caller sets the maximum lifetime and envelope size. The
reader returns the message ID, thread ID, expiry in epoch seconds and
validated Communication entries. The Gateway uses those values for durable
replay admission and result correlation, and applies current actor and
operation authorization before scheduling or returning work.

The local tests use actual ML-KEM decryption and ML-DSA verification. They
reject unsigned or altered input, a substituted signing key, a mismatched
receiver key, expired messages and a different registered client or route.
Gateway and portal integration require separate evidence for current
enrollment resolution, replay persistence, execution, response encryption
and revocation.

## Ownership and tasks

- Canonical contract and fixture proof:
  [antifraud-data-utils-ts issue #2](https://github.com/antifraudservices/antifraud-data-utils-ts/issues/2).
- Runtime-neutral orchestration:
  [antifraud-sdk-core-ts issue #5](https://github.com/antifraudservices/antifraud-sdk-core-ts/issues/5).
- Trusted Node transport:
  [antifraud-sdk-node-ts issue #5](https://github.com/antifraudservices/antifraud-sdk-node-ts/issues/5).
- Confidential persistence and retrieval:
  [antifraud-gw-node-ts issue #1](https://github.com/antifraudservices/antifraud-gw-node-ts/issues/1).
- Reusable controlled attachment panel:
  [antifraud-portal-components-react issue #5](https://github.com/antifraudservices/antifraud-portal-components-react/issues/5).
- Professional portal:
  [antifraud-professional-nextjs issue #1](https://github.com/antifraudservices/antifraud-professional-nextjs/issues/1).
- Personal portal:
  [antifraud-personal-next issue #1](https://github.com/antifraudservices/antifraud-personal-next/issues/1).

The C2PA and ML-DSA interoperability proof is tracked separately in
[antifraud-data-utils-ts issue #3](https://github.com/antifraudservices/antifraud-data-utils-ts/issues/3).
