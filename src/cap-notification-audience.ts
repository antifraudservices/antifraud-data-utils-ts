import type { InstitutionalNotificationAudience } from './institutional-notification-audience.js'

export type VerifiedCapAuthority = Readonly<{
  publisher: string
  sender: string
  status: 'Actual' | 'Exercise' | 'Test'
  topic: string
  areaCodeName: string
}>

const capCategories = ['Geo', 'Met', 'Safety', 'Security', 'Rescue', 'Fire', 'Health', 'Env', 'Transport', 'Infra', 'CBRNE', 'Other'] as const
const capUrgencies = ['Immediate', 'Expected', 'Future', 'Past', 'Unknown'] as const
const capSeverities = ['Extreme', 'Severe', 'Moderate', 'Minor', 'Unknown'] as const
const capCertainties = ['Observed', 'Likely', 'Possible', 'Unlikely', 'Unknown'] as const

type CapReference = Readonly<{ sender: string; identifier: string; sentAt: string }>
type CapNoticeBase = Readonly<{ identifier: string; sentAt: string; references: readonly CapReference[] }>
export type VerifiedCapNotice =
  | (CapNoticeBase & Readonly<{kind: 'Cancel'; publisher: string; topic: string}>)
  | (CapNoticeBase & Readonly<{
    kind: 'Alert' | 'Update'
    effectiveAt: string
    expiresAt: string
    language: string
    headline: string
    event: string
    categories: readonly (typeof capCategories)[number][]
    urgency: (typeof capUrgencies)[number]
    severity: (typeof capSeverities)[number]
    certainty: (typeof capCertainties)[number]
    description?: string
    instruction?: string
    audience: InstitutionalNotificationAudience
  }>)

/**
 * Projects a parsed CAP 1.2 message after issuer verification by its transport.
 * This profile uses a registered geocode vocabulary for exact audience matching.
 */
export function projectVerifiedCapNotice(input: Readonly<{
  alert: unknown
  authority: VerifiedCapAuthority
  locale?: string
}>): VerifiedCapNotice {
  const alert = capObject(input.alert)
  const {authority} = input
  if (alert.sender !== authority.sender || alert.status !== authority.status
    || !['Actual', 'Exercise', 'Test'].includes(authority.status)
    || alert.scope !== 'Public'
    || !authority.sender.trim() || !authority.publisher.trim() || !authority.topic.trim() || !authority.areaCodeName.trim()) {
    throw new TypeError('cap_authority_mismatch')
  }
  const identifier = capText(alert.identifier, 'cap_identifier_invalid')
  const sentAt = capTime(alert.sent)
  const kind = alert.msgType
  if (kind !== 'Alert' && kind !== 'Update' && kind !== 'Cancel') throw new TypeError('cap_message_type_unsupported')
  const references = readCapReferences(alert.references, authority.sender, sentAt)
  if (kind !== 'Alert' && !references.length) throw new TypeError('cap_reference_required')
  if (kind === 'Cancel') return {kind, identifier, sentAt, references, publisher: authority.publisher, topic: authority.topic}

  const info = capList(alert.info).map(capObject)
  const selected = info.find(item => capLanguage(item.language).toLowerCase() === input.locale?.toLowerCase()) ?? info[0]
  if (!selected) throw new TypeError('cap_info_required')
  const categories = [...new Set(capList(selected.category).map(value => capCode(value, capCategories, 'cap_category_invalid')))]
  if (!categories.length) throw new TypeError('cap_category_required')
  const effectiveAt = selected.effective === undefined ? sentAt : capTime(selected.effective)
  const expiresAt = capTime(selected.expires)
  if (Date.parse(expiresAt) <= Math.max(Date.parse(effectiveAt), Date.parse(sentAt))) {
    throw new TypeError('cap_validity_invalid')
  }
  const targetAreas = new Set<string>()
  for (const rawArea of capList(selected.area)) {
    const area = capObject(rawArea)
    for (const rawGeocode of capList(area.geocode)) {
      const geocode = capObject(rawGeocode)
      if (geocode.valueName === authority.areaCodeName) targetAreas.add(capText(geocode.value, 'cap_area_code_invalid'))
    }
  }
  if (!targetAreas.size || targetAreas.size > 100) throw new TypeError('cap_target_areas_invalid')
  return {
    kind, identifier, sentAt, references, effectiveAt, expiresAt,
    language: capLanguage(selected.language), headline: capText(selected.headline, 'cap_headline_invalid'),
    event: capText(selected.event, 'cap_event_invalid'), categories,
    urgency: capCode(selected.urgency, capUrgencies, 'cap_urgency_invalid'),
    severity: capCode(selected.severity, capSeverities, 'cap_severity_invalid'),
    certainty: capCode(selected.certainty, capCertainties, 'cap_certainty_invalid'),
    ...(selected.description === undefined ? {} : {description: capText(selected.description, 'cap_description_invalid')}),
    ...(selected.instruction === undefined ? {} : {instruction: capText(selected.instruction, 'cap_instruction_invalid')}),
    audience: {publisher: authority.publisher, topic: authority.topic, targetAreas: [...targetAreas]},
  }
}

function capObject(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('cap_element_invalid')
  return value as Record<string, unknown>
}

function capList(value: unknown): readonly unknown[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.length > 100) throw new TypeError('cap_element_list_invalid')
  return value
}

function capCode<T extends string>(value: unknown, allowed: readonly T[], fault: string): T {
  const code = allowed.find(candidate => candidate === value)
  if (code === undefined) throw new TypeError(fault)
  return code
}

function capText(value: unknown, fault: string): string {
  if (typeof value !== 'string' || !value.trim() || value.length > 4096) throw new TypeError(fault)
  return value.trim()
}

function capLanguage(value: unknown): string {
  return value === undefined ? 'en-US' : capText(value, 'cap_language_invalid')
}

function capTime(value: unknown): string {
  const text = capText(value, 'cap_timestamp_invalid')
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$/u.test(text)) throw new TypeError('cap_timestamp_invalid')
  const [year, month, day] = text.slice(0, 10).split('-').map(Number)
  const calendar = new Date(0)
  calendar.setUTCFullYear(year, month - 1, day)
  const time = Date.parse(text)
  if (!Number.isFinite(time) || calendar.getUTCFullYear() !== year
    || calendar.getUTCMonth() !== month - 1 || calendar.getUTCDate() !== day) throw new TypeError('cap_timestamp_invalid')
  return new Date(time).toISOString()
}

function readCapReferences(value: unknown, expectedSender: string, sentAt: string): readonly CapReference[] {
  if (value === undefined) return []
  return capText(value, 'cap_reference_invalid').split(/\s+/u).map(reference => {
    const parts = reference.split(',')
    const [sender, identifier, sent] = parts
    if (parts.length !== 3 || sender !== expectedSender || !identifier) throw new TypeError('cap_reference_invalid')
    const previousSentAt = capTime(sent)
    if (Date.parse(previousSentAt) >= Date.parse(sentAt)) throw new TypeError('cap_reference_invalid')
    return {sender, identifier, sentAt: previousSentAt}
  })
}
