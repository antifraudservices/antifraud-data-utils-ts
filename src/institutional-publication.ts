import {decodeProtectedHeader} from 'jose'
import {verifyPinnedDetachedJws, type PinnedVerificationKey} from './clearing-house.js'
import type {ICryptography} from './cryptography/cryptography-contract.js'

const resourceType = 'publication'

const claims = {
  version: 'org.schema.SpecialAnnouncement.version',
  publisher: 'org.schema.SpecialAnnouncement.publisher',
  title: 'org.schema.SpecialAnnouncement.name',
  text: 'org.schema.SpecialAnnouncement.text',
  publishedAt: 'org.schema.SpecialAnnouncement.datePosted',
  expiresAt: 'org.schema.SpecialAnnouncement.expires',
  organization: 'Publication.organization',
  jurisdiction: 'Publication.jurisdiction',
  sector: 'Publication.sector',
  topic: 'Publication.topic',
  action: 'Publication.action',
  previousVersion: 'Publication.previousVersion',
  changedAt: 'Publication.changedAt',
  actor: 'Publication.actor',
} as const
const audienceType = 'Publication.audience'
const audienceRecipients = 'Publication.recipient'
const allowedClaims = new Set<string>([...Object.values(claims), audienceType, audienceRecipients])

type PublicationAudience = Readonly<{type: 'public'}>
  | Readonly<{type: 'organization'; recipients: readonly string[]}>

export type InstitutionalPublication = Readonly<{
  id: string; version: string; previousVersion?: string; action: 'publish' | 'update' | 'withdraw'
  publisher: string; organization: string; jurisdiction: string; sector: string; topic: string
  audience: PublicationAudience; title: string; text: string
  publishedAt: string; expiresAt?: string; changedAt: string; actor: string
}>

/** Scope and recipient references resolved from the reader's current organization authorizations. */
export type OrganizationPublicationAccess = Readonly<
  Pick<InstitutionalPublication, 'publisher' | 'organization' | 'jurisdiction' | 'sector'>
  & {recipients: readonly string[]}
>

export type InstitutionalPublicationDocument = Readonly<{
  jsonapi: Readonly<{version: '1.1'}>
  data: readonly [Readonly<{
    type: typeof resourceType
    id: string
    meta: Readonly<{claims: Readonly<Record<string, string | readonly string[]>>}>
  }>]
}>

const invalid = () => new TypeError('Invalid institutional publication.')
type RecordValue = Record<string, unknown>
const scopeFields = ['publisher', 'organization', 'jurisdiction', 'sector'] as const
const identityFields = ['id', ...scopeFields, 'topic', 'publishedAt'] as const

function record(value: unknown): RecordValue {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalid()
  return value as RecordValue
}

function boundedText(value: unknown, limit: number): string {
  if (typeof value !== 'string' || !value.trim() || value.length > limit) throw invalid()
  return value
}

function identifier(value: unknown): string {
  const result = boundedText(value, 512)
  if (/\s|[\p{Cc}\p{Bidi_Control}]/u.test(result)) throw invalid()
  return result
}

function instant(value: unknown): string {
  const result = boundedText(value, 24)
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(result)
    || !Number.isFinite(Date.parse(result)) || new Date(result).toISOString() !== result) throw invalid()
  return result
}

function normalizeAudience(value: unknown): PublicationAudience {
  const {type, recipients} = record(value)
  if (type === 'public' && recipients === undefined) return Object.freeze({type})
  if (type !== 'organization' || !Array.isArray(recipients) || !recipients.length || recipients.length > 100) throw invalid()
  const references = recipients.map(identifier).sort()
  if (new Set(references).size !== references.length) throw invalid()
  return Object.freeze({type, recipients: Object.freeze(references)})
}

function normalize(value: RecordValue): InstitutionalPublication {
  const {action} = value
  if (action !== 'publish' && action !== 'update' && action !== 'withdraw') throw invalid()
  const version = identifier(value.version)
  const previousVersion = value.previousVersion === undefined ? undefined : identifier(value.previousVersion)
  const publishedAt = instant(value.publishedAt)
  const changedAt = instant(value.changedAt)
  const expiresAt = value.expiresAt === undefined ? undefined : instant(value.expiresAt)
  if (changedAt < publishedAt || (expiresAt && expiresAt <= publishedAt)
    || (action === 'publish' ? previousVersion !== undefined || changedAt !== publishedAt
      : !previousVersion || previousVersion === version)) throw invalid()
  return Object.freeze({
    id: identifier(value.id), version, action,
    ...(previousVersion === undefined ? {} : {previousVersion}),
    publisher: identifier(value.publisher), organization: identifier(value.organization),
    jurisdiction: identifier(value.jurisdiction), sector: identifier(value.sector), topic: identifier(value.topic),
    audience: normalizeAudience(value.audience), title: boundedText(value.title, 256), text: boundedText(value.text, 16_384),
    publishedAt, changedAt, ...(expiresAt === undefined ? {} : {expiresAt}), actor: identifier(value.actor),
  })
}

/** Constructs the claims-first primary document. Caller authority is checked by the publishing service. */
export function buildInstitutionalPublication(input: InstitutionalPublication): InstitutionalPublicationDocument {
  const value = normalize(record(input))
  const flat: Record<string, string | readonly string[]> = {[audienceType]: value.audience.type}
  for (const field of Object.keys(claims) as (keyof typeof claims)[]) {
    const claim = value[field]
    if (claim !== undefined) flat[claims[field]] = claim
  }
  if (value.audience.type === 'organization') flat[audienceRecipients] = value.audience.recipients
  const resource = Object.freeze({type: resourceType, id: value.id, meta: Object.freeze({claims: Object.freeze(flat)})})
  const data: InstitutionalPublicationDocument['data'] = Object.freeze([resource])
  return Object.freeze({jsonapi: Object.freeze({version: '1.1' as const}), data})
}

export function readInstitutionalPublication(input: unknown): InstitutionalPublication {
  const document = record(input)
  if (record(document.jsonapi).version !== '1.1' || !Array.isArray(document.data) || document.data.length !== 1) throw invalid()
  const resource = record(document.data[0])
  if (resource.type !== resourceType || Object.keys(resource).some(key => !['type', 'id', 'meta'].includes(key))) throw invalid()
  const flat = record(record(resource.meta).claims)
  if (Object.keys(flat).some(key => !allowedClaims.has(key))) throw invalid()
  const fields = Object.fromEntries(Object.entries(claims).map(([field, claim]) => [field, flat[claim]]))
  return normalize({...fields, id: resource.id, audience: {type: flat[audienceType], recipients: flat[audienceRecipients]}})
}

/** Checks lineage against the exact current record before persisting a revision. */
export function assertInstitutionalPublicationTransition(previous: unknown, next: unknown): void {
  const from = readInstitutionalPublication(previous)
  const to = readInstitutionalPublication(next)
  if (from.action === 'withdraw' || to.action === 'publish' || to.previousVersion !== from.version
    || identityFields.some(field => from[field] !== to[field]) || to.changedAt < from.changedAt
    || from.audience.type !== to.audience.type) throw invalid()
  if (to.action === 'withdraw' && (from.title !== to.title || from.text !== to.text
    || from.expiresAt !== to.expiresAt || JSON.stringify(from.audience) !== JSON.stringify(to.audience))) throw invalid()
}

function activeAt(value: InstitutionalPublication, now: string): boolean {
  return value.action !== 'withdraw' && now >= value.changedAt && (!value.expiresAt || now < value.expiresAt)
}

/**
 * Reads a version from the authoritative publication store for a currently
 * authorized organization reader. The service resolves access from the
 * authenticated session and current membership records before calling this.
 */
export function readOrganizationPublicationVersion(input: Readonly<{
  current: unknown
  selected: unknown
  version: string
  access?: OrganizationPublicationAccess
  at: string
}>): InstitutionalPublication | undefined {
  const {access} = input
  if (!access?.recipients.length) return undefined
  const current = readInstitutionalPublication(input.current)
  const selected = readInstitutionalPublication(input.selected)
  const now = instant(input.at)
  if (selected.version !== input.version
    || identityFields.some(field => current[field] !== selected[field])
    || scopeFields.some(field => current[field] !== access[field])
    || current.audience.type !== 'organization' || selected.audience.type !== 'organization'
    || selected.changedAt > current.changedAt || !activeAt(current, now) || !activeAt(selected, now)) return undefined

  const authorized = new Set(access.recipients)
  if (!current.audience.recipients.some(recipient => authorized.has(recipient))
    || !selected.audience.recipients.some(recipient => authorized.has(recipient))) return undefined
  return current.version === selected.version ? current : selected
}

/** Projects the currently valid public version, without internal actor or recipient references. */
export function projectPublicSpecialAnnouncement(input: unknown, at: string) {
  const value = readInstitutionalPublication(input)
  const now = instant(at)
  if (value.audience.type !== 'public' || !activeAt(value, now)) return undefined
  return {
    '@context': 'https://schema.org', '@type': 'SpecialAnnouncement',
    identifier: value.id, version: value.version, publisher: {'@id': value.publisher},
    name: value.title, text: value.text, datePosted: value.publishedAt,
    ...(value.expiresAt === undefined ? {} : {expires: value.expiresAt}),
    spatialCoverage: {'@type': 'Place', identifier: value.jurisdiction},
  } as const
}

const eventType = 'publication-event'
const eventClaims = {
  issuer: 'PublicationEvent.issuer',
  audience: 'PublicationEvent.audience',
  network: 'PublicationEvent.network',
  subscription: 'PublicationEvent.subscription',
  issuedAt: 'PublicationEvent.issuedAt',
  publicationId: 'PublicationEvent.publication',
  version: 'PublicationEvent.version',
  action: 'PublicationEvent.action',
  publisher: 'PublicationEvent.publisher',
  organization: 'PublicationEvent.organization',
  jurisdiction: 'PublicationEvent.jurisdiction',
  sector: 'PublicationEvent.sector',
  topic: 'PublicationEvent.topic',
} as const
const networkKinds = ['local-network', 'test-network', 'network'] as const
type PublicationEventNetwork = typeof networkKinds[number]

export type InstitutionalPublicationDelivery = Readonly<{
  id: string
  issuer: string
  audience: string
  network: PublicationEventNetwork
  subscription: string
  issuedAt: string
}>

export type InstitutionalPublicationEvent = Readonly<InstitutionalPublicationDelivery
  & Pick<InstitutionalPublication, 'version' | 'action' | 'publisher' | 'organization' | 'jurisdiction' | 'sector' | 'topic'>
  & {publicationId: string}>

export type InstitutionalPublicationEventDocument = Readonly<{
  jsonapi: Readonly<{version: '1.1'}>
  data: readonly [Readonly<{
    type: typeof eventType
    id: string
    meta: Readonly<{claims: Readonly<Record<string, string>>}>
  }>]
}>

function serviceDid(value: unknown): string {
  const did = identifier(value)
  if (!/^did:web:[a-z0-9.-]+(?:%3[Aa][0-9]+)?(?::[a-zA-Z0-9._~%!-]+)*$/u.test(did)) throw invalid()
  return did
}

function normalEvent(value: RecordValue): InstitutionalPublicationEvent {
  const {action, network} = value
  if ((action !== 'publish' && action !== 'update' && action !== 'withdraw')
    || !networkKinds.includes(network as PublicationEventNetwork)) throw invalid()
  return Object.freeze({
    id: identifier(value.id), issuer: serviceDid(value.issuer), audience: serviceDid(value.audience),
    network: network as PublicationEventNetwork, subscription: identifier(value.subscription), issuedAt: instant(value.issuedAt),
    publicationId: identifier(value.publicationId), version: identifier(value.version), action,
    publisher: identifier(value.publisher), organization: identifier(value.organization),
    jurisdiction: identifier(value.jurisdiction), sector: identifier(value.sector), topic: identifier(value.topic),
  })
}

/** Projects a committed public revision into a minimal signal ready for sender authentication. */
export function buildInstitutionalPublicationEvent(
  document: unknown,
  delivery: InstitutionalPublicationDelivery,
): InstitutionalPublicationEventDocument {
  const publication = readInstitutionalPublication(document)
  if (publication.audience.type !== 'public') throw new TypeError('A public publication is required for event delivery.')
  if (Object.keys(record(delivery)).length !== 6) throw invalid()
  const {id, issuer, audience, network, subscription, issuedAt} = delivery
  const {version, action, publisher, organization, jurisdiction, sector, topic} = publication
  const event = normalEvent({id, issuer, audience, network, subscription, issuedAt,
    publicationId: publication.id, version, action, publisher, organization, jurisdiction, sector, topic})
  if (event.issuedAt < publication.changedAt) throw invalid()
  const flat = Object.fromEntries(
    (Object.keys(eventClaims) as (keyof typeof eventClaims)[]).map(field => [eventClaims[field], event[field]]),
  )
  const data: InstitutionalPublicationEventDocument['data'] = Object.freeze([
    Object.freeze({type: eventType, id, meta: Object.freeze({claims: Object.freeze(flat)})}),
  ])
  return Object.freeze({jsonapi: Object.freeze({version: '1.1' as const}), data})
}

/** Validates structure after the caller has verified the actual signed bytes. */
export function readInstitutionalPublicationEvent(input: unknown): InstitutionalPublicationEvent {
  const document = record(input)
  const jsonapi = record(document.jsonapi)
  if (Object.keys(document).length !== 2 || Object.keys(jsonapi).length !== 1 || jsonapi.version !== '1.1'
    || !Array.isArray(document.data) || document.data.length !== 1) throw invalid()
  const resource = record(document.data[0])
  const meta = record(resource.meta)
  if (resource.type !== eventType || Object.keys(resource).length !== 3 || Object.keys(meta).length !== 1) throw invalid()
  const flat = record(meta.claims)
  const mappings = Object.entries(eventClaims)
  if (Object.keys(flat).length !== mappings.length) throw invalid()
  return normalEvent({id: resource.id, ...Object.fromEntries(mappings.map(([field, claim]) => [field, flat[claim]]))})
}

/** Projects the selected version only while it and its authoritative current head remain publicly visible. */
export function projectInstitutionalPublicationEventReadback(input: Readonly<{
  event: InstitutionalPublicationEvent
  selected: unknown
  current: unknown
  at: string
}>) {
  const {event, selected, current, at} = input
  const publication = readInstitutionalPublication(selected)
  const head = readInstitutionalPublication(current)
  if (event.publicationId !== publication.id || event.issuedAt < publication.changedAt
    || (['version', 'action', ...scopeFields, 'topic'] as const).some(field => event[field] !== publication[field])
    || identityFields.some(field => head[field] !== publication[field]) || publication.changedAt > head.changedAt
    || head.audience.type !== 'public' || !activeAt(head, instant(at))) return undefined
  return projectPublicSpecialAnnouncement(selected, at)
}

const deliveryScope = ['issuer', 'audience', 'network', 'subscription', 'jurisdiction', 'sector', 'publisher', 'organization', 'topic'] as const
export type InstitutionalPublicationEventTrust = Readonly<Pick<InstitutionalPublicationEvent, typeof deliveryScope[number]> & {
  key: PinnedVerificationKey & {kid: string}
  now: number
  maxAgeMs: number
}>

/** Verify a notification using current, receiver-owned service admission and subscription evidence. */
export async function verifyInstitutionalPublicationEvent(
  body: Uint8Array,
  proof: string,
  trust: InstitutionalPublicationEventTrust,
  cryptography?: ICryptography,
): Promise<InstitutionalPublicationEvent> {
  if (!(body instanceof Uint8Array) || !body.length || body.length > 16384
    || typeof proof !== 'string' || proof.length > 16384 || !trust.key?.kid
    || !Number.isSafeInteger(trust.now) || !Number.isSafeInteger(trust.maxAgeMs) || trust.maxAgeMs < 1) throw invalid()
  const bytes = new Uint8Array(body)
  const header = decodeProtectedHeader(proof)
  if (Object.keys(header).length !== 4 || typeof header.alg !== 'string' || header.kid !== trust.key.kid
    || header.b64 !== false || !Array.isArray(header.crit) || header.crit.length !== 1 || header.crit[0] !== 'b64') throw invalid()
  await verifyPinnedDetachedJws(bytes, proof, {...trust.key}, cryptography)
  const decoded = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes)
  const event = readInstitutionalPublicationEvent(JSON.parse(decoded))
  const issuedAt = Date.parse(event.issuedAt)
  if (deliveryScope.some(field => event[field] !== trust[field])
    || issuedAt > trust.now + 30_000 || trust.now - issuedAt >= trust.maxAgeMs) throw invalid()
  return event
}
