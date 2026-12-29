import type {DidCommBinaryAttachment} from './identity-assurance/didcomm-binary-attachment.js'

const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const
type Method = typeof methods[number]
type Resource = Readonly<Record<string, unknown>> & Readonly<{type: string; id: string}>

export type CommunicationBatchOperation = Resource & Readonly<{
  meta: Readonly<Record<string, unknown>> & Readonly<{request: Readonly<{method: Method; operation: string}>}>
}>

export type CommunicationBatchEntry = Readonly<{
  communication: Resource & Readonly<{type: 'Communication'}>
  attachments: readonly DidCommBinaryAttachment[]
  operations: readonly CommunicationBatchOperation[]
}>

function invalid(message: string): never {
  throw new TypeError('Invalid Communication batch: ' + message)
}

function object(value: unknown, description: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(description + ' must be an object.')
  return value as Record<string, unknown>
}

function array(value: unknown, description: string, required = false): readonly unknown[] {
  if (!Array.isArray(value) || (required && value.length === 0)) invalid(description + ' must be an array with the required entries.')
  return value
}

function identifier(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value === value.trim()
}

function primaryData(value: unknown): readonly unknown[] {
  const document = object(value, 'The JSON:API primary document')
  if ('entry' in document || 'attachments' in document || 'resourceType' in document) {
    invalid('Use JSON:API data and envelope attachments.')
  }
  return array(document.data, 'Primary data', true)
}

function resource(value: unknown): Resource {
  const entry = object(value, 'The resource')
  if (!identifier(entry.id) || !identifier(entry.type)) invalid('Resources require an exact type and ID.')
  if ('payload' in entry || 'attachments' in entry || 'resource' in entry || 'resourceType' in entry) {
    invalid('Use JSON:API relationships to reference envelope attachments.')
  }
  return {...entry, type: entry.type, id: entry.id}
}

function binary(attachment: Record<string, unknown>, id: string): DidCommBinaryAttachment {
  const {media_type, byte_count} = attachment
  const data = object(attachment.data, 'Binary attachment data')
  if (typeof media_type !== 'string' || !/^[^\s/]+\/[^\s/]+$/u.test(media_type) ||
    typeof byte_count !== 'number' || !Number.isSafeInteger(byte_count) || byte_count < 0) {
    invalid('Binary attachments require a media type and byte count.')
  }
  if (Object.keys(data).length === 1 && typeof data.base64 === 'string' && /^[A-Za-z0-9_-]+$/u.test(data.base64) &&
    data.base64.length % 4 !== 1 && Math.floor(data.base64.length * 6 / 8) === byte_count) {
    return {id, media_type, byte_count, data: {base64: data.base64}}
  }
  if (Object.keys(data).length === 2 && Array.isArray(data.links) && data.links.length === 1 &&
    identifier(data.links[0]) && identifier(data.hash)) {
    return {id, media_type, byte_count, data: {links: [data.links[0]], hash: data.hash}}
  }
  return invalid('Expected inline bytes or one protected link and digest.')
}

function operationDocument(attachment: Record<string, unknown>): readonly CommunicationBatchOperation[] {
  const data = object(attachment.data, 'Operation attachment data')
  if (attachment.media_type !== 'application/vnd.api+json' || Object.keys(data).length !== 1 || !Object.hasOwn(data, 'json')) {
    invalid('An operation document requires an inline JSON:API attachment.')
  }
  return primaryData(data.json).map(value => {
    const entry = resource(value)
    const meta = object(entry.meta, 'Operation metadata')
    const request = object(meta.request, 'Operation request')
    const method = methods.find(candidate => candidate === request.method)
    if (!method || typeof request.operation !== 'string' || !/^[a-z][a-z0-9-]*$/u.test(request.operation) ||
      Object.keys(request).length !== 2) {
      invalid('Work entries require a supported logical method and operation name.')
    }
    return {...entry, meta: {...meta, request: {method, operation: request.operation}}}
  })
}

/** Resolve a decrypted message's structural bindings before any entry can be dispatched.
 * Authentication, authorization, file digest verification and link retrieval belong to the caller.
 */
export function readDidCommCommunicationBatch(value: unknown): readonly CommunicationBatchEntry[] {
  const envelope = object(value, 'The message')
  const attachments = new Map<string, Record<string, unknown>>()
  const rawAttachments = envelope.attachments === undefined ? [] : array(envelope.attachments, 'Envelope attachments')
  for (const raw of rawAttachments) {
    const attachment = object(raw, 'The attachment')
    if (!identifier(attachment.id) || attachments.has(attachment.id)) invalid('Attachment IDs must be exact and unique.')
    attachments.set(attachment.id, attachment)
  }

  function resolve(reference: unknown): [id: string, attachment: Record<string, unknown>] {
    const {type, id} = object(reference, 'The attachment reference')
    if (type !== 'Attachment' || !identifier(id)) invalid('Expected a typed attachment reference.')
    const attachment = attachments.get(id)
    if (!attachment) invalid('Attachment references must resolve once in the enclosing message.')
    attachments.delete(id)
    return [id, attachment]
  }

  const communicationIds = new Set<string>()
  const entries = primaryData(envelope.body).map((raw): CommunicationBatchEntry => {
    const communication = resource(raw)
    if (communication.type !== 'Communication' || communicationIds.has(communication.id)) {
      invalid('Primary data requires uniquely identified Communications.')
    }
    communicationIds.add(communication.id)
    const relationships = communication.relationships === undefined ? {} : object(communication.relationships, 'Communication relationships')
    const files = relationships.attachments === undefined ? [] : array(
      object(relationships.attachments, 'The attachment relationship').data, 'The attachment references',
    )
    const linked = files.map(reference => {
      const [id, attachment] = resolve(reference)
      return binary(attachment, id)
    })
    const operations = relationships.operationDocument === undefined ? [] : operationDocument(resolve(
      object(relationships.operationDocument, 'The operation document relationship').data,
    )[1])
    return {communication: {...communication, type: 'Communication'}, attachments: linked, operations}
  })
  if (attachments.size) invalid('Every envelope attachment requires one Communication reference.')
  return entries
}
