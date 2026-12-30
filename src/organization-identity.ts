// Copyright 2026 Antifraud Services Inc. under the Apache License, Version 2.0.
import { decodeBase58btc } from './encoding/base58btc.js'
import { hashCanonicalActorContact } from './encoding/actor-contact-hash.js'

const organizationIdentityZones = new Set(['na', 'eu', 'latam', 'africa', 'apac', 'cn', 'wsa'])

/** Resolve an already verified legal jurisdiction through the operator's approved routing map. */
export function resolveGovernedOrganizationIdentityChannel(routes: unknown, jurisdiction?: string): string {
  const entries = routes && typeof routes === 'object' && !Array.isArray(routes) ? Object.entries(routes) : []
  if (!entries.length || entries.some(([country, zone]) => !/^[A-Z]{2}$/u.test(country)
    || typeof zone !== 'string' || !organizationIdentityZones.has(zone)
    || (country === 'CN') !== (zone === 'cn'))) {
    throw new Error('Invalid governed organization identity routes.')
  }
  const normalized = typeof jurisdiction === 'string' ? jurisdiction.trim().toUpperCase() : ''
  if (!/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(normalized)) {
    throw new Error('Organization identity requires a verified jurisdiction.')
  }
  const country = normalized.slice(0, 2)
  const zone = entries.find(([key]) => key === country)?.[1]
  if (!zone) throw new Error('Organization identity jurisdiction has no governed channel.')
  return `identity-${zone}`
}

/** Normalizes a full UUID representation; a short display identifier is never an identity. */
export function normalizeUuid(input: string | undefined): string | undefined {
  if (!input) return undefined
  let value = String(input).trim().replace(/^urn:uuid:/u, '')
  const slash = value.indexOf('/')
  if (slash >= 0) value = value.slice(slash + 1)
  if (value.startsWith('z')) {
    try {
      const bytes = decodeBase58btc(value)
      if (bytes.length !== 16) return undefined
      return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
    } catch {
      return undefined
    }
  }
  const hex = value.replaceAll('-', '').toLowerCase()
  return /^[0-9a-f]{32}$/u.test(hex) ? hex : undefined
}

/** Host-only authority identity; paths, user information and transport credentials are excluded. */
export function buildAuthorityDidWeb(input:Readonly<{authority:string}>):string{
  const raw=String(input.authority??'').trim()
  if(!raw)throw new TypeError('did_authority_required')
  const url=new URL(raw.includes('://')?raw:`https://${raw}`)
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw new TypeError('did_authority_invalid')
  return `did:web:${url.host.toLowerCase().replaceAll(':','%3A')}`
}

export const StableActorContactKinds = Object.freeze({ Email: 'email', Phone: 'phone' } as const)

/** Prefix/alphabet syntax only: no multihash decoding, digest validation or actor authority is established. */
export function isStableActorIdentifier(value: unknown): boolean {
  return typeof value === 'string' && /^urn:multibase:z[1-9A-HJ-NP-Za-km-z]+$/u.test(value.trim())
}

export type StableActorContactKind = typeof StableActorContactKinds[keyof typeof StableActorContactKinds]
export type ActorContactInput = Readonly<{ contactKind: StableActorContactKind; contact: string }>
export type OrganizationEmployeeIdentityInput = ActorContactInput & Readonly<{
  organizationDidWeb: string
  role: string
  deviceId?: string
}>

/** Normalization is a data operation, never proof of contact possession. */
export function normalizeActorContact(input: ActorContactInput): string {
  const raw = String(input.contact || '').trim()
  if (input.contactKind === StableActorContactKinds.Email) {
    const email = raw.replace(/^mailto:/iu, '').replace(/\s+/gu, '').toLowerCase()
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email)) {
      throw new TypeError('Actor email is invalid')
    }
    return email
  }
  if (input.contactKind === StableActorContactKinds.Phone) {
    const telephone = raw.replace(/^tel:/iu, '')
    if (/[^\d+\s().-]/u.test(telephone)) throw new TypeError('Actor telephone is invalid')
    const normalized = telephone.replace(/[^\d+]/gu, '')
    if (!/^\+[1-9]\d{1,14}$/u.test(normalized)) throw new TypeError('Actor telephone requires E.164')
    return normalized
  }
  throw new TypeError('Actor contact kind must be email or phone')
}

/** Builds the existing opaque SHA3-256 multihash actor identifier. */
export function buildStableActorIdentifier(input: ActorContactInput): string {
  const contact = normalizeActorContact(input)
  // Existing actor contract: multihash(SHA3-256), code 0x16, digest size 0x20.
  // Compatibility is checked against the published predecessor in tests only;
  // the runtime does not depend on that frozen package.
  return hashCanonicalActorContact(contact)
}

/** Extracts an existing opaque employee actor component, without validating DID authority, role or hash material. */
export function stableActorIdentifierFromDidWeb(didWeb: string): string {
  const match = /:employee:(z[^:]+):[^:]+(?:[:]|$)/u.exec(String(didWeb || '').trim())
  if (!match) throw new TypeError('DID does not contain an employee actor binding')
  return `urn:multibase:${match[1]}`
}

/** Builds the existing organization employee DID, keeping role and actor separate. */
export function buildOrganizationEmployeeDidWeb(input: OrganizationEmployeeIdentityInput): string {
  const organizationDidWeb = String(input.organizationDidWeb || '').trim()
  const role = String(input.role || '').trim()
  if (!/^did:web:[^\s]+$/u.test(organizationDidWeb)) throw new TypeError('Organization did:web is required')
  if (!role) throw new TypeError('Organization employee role is required')
  const stableActor = buildStableActorIdentifier(input).slice('urn:multibase:'.length)
  return [organizationDidWeb, 'employee', stableActor, role, input.deviceId?.trim()]
    .filter(Boolean).join(':')
}
