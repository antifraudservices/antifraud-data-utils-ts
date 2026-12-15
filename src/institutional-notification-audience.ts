export type InstitutionalNotificationSubscription = Readonly<{
  topic: string
  publisher?: string
}>

export type InstitutionalNotificationAudience = Readonly<{
  topic: string
  publisher: string
  targetAreas?: readonly string[]
}>

/**
 * Matches an opted-in audience using opaque identifiers. The caller supplies
 * the publisher from verified evidence and the recipient areas authorized by
 * its location policy. An area restriction requires an exact match.
 */
export function matchesInstitutionalNotificationAudience(input: Readonly<{
  subscriptions: readonly InstitutionalNotificationSubscription[]
  audience: InstitutionalNotificationAudience
  recipientAreas: readonly string[]
}>): boolean {
  const {subscriptions, audience, recipientAreas} = input
  if (!audience.topic.trim() || !audience.publisher.trim()) return false
  const optedIn = subscriptions.some(subscription =>
    subscription.topic === audience.topic
    && (subscription.publisher === undefined || subscription.publisher === audience.publisher),
  )
  if (!optedIn) return false
  return audience.targetAreas === undefined
    || audience.targetAreas.some(area => area.trim() !== '' && recipientAreas.includes(area))
}
