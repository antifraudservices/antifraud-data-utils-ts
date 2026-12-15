/** Booking states shared by service workflows and mapped by each exchange profile. */
export const BookingStatuses = Object.freeze({
  Requested: 'requested',
  Offered: 'offered',
  Confirmed: 'confirmed',
  Arrived: 'arrived',
  Completed: 'completed',
  Cancelled: 'cancelled',
} as const)

export type BookingStatus = typeof BookingStatuses[keyof typeof BookingStatuses]

export const BookingSlotStatuses = Object.freeze({
  Tentative: 'tentative',
  Occupied: 'occupied',
} as const)

export const BookingCapacityEffects = Object.freeze({
  Commit: 'commit',
  Release: 'release',
  Keep: 'keep',
} as const)

export type BookingActor = 'provider' | 'recipient'
export type BookingDecision = 'accept' | 'decline' | 'cancel' | 'arrive' | 'complete'

export type BookingDecisionPolicy = Readonly<{
  from: readonly BookingStatus[]
  to: BookingStatus
  capacity: typeof BookingCapacityEffects[keyof typeof BookingCapacityEffects]
}>

const S = BookingStatuses
const C = BookingCapacityEffects
const reschedulable = Object.freeze([S.Requested, S.Offered, S.Confirmed] as readonly BookingStatus[])

function decision(from: readonly BookingStatus[], to: BookingStatus, capacity: BookingDecisionPolicy['capacity']): BookingDecisionPolicy {
  return Object.freeze({ from: Object.freeze(from), to, capacity })
}

const policies: Record<BookingActor, ReadonlyMap<BookingDecision, BookingDecisionPolicy>> = {
  provider: new Map([
    ['accept', decision([S.Requested], S.Confirmed, C.Commit)],
    ['cancel', decision(reschedulable, S.Cancelled, C.Release)],
    ['arrive', decision([S.Confirmed], S.Arrived, C.Keep)],
    ['complete', decision([S.Arrived], S.Completed, C.Keep)],
  ]),
  recipient: new Map([
    ['accept', decision([S.Offered], S.Confirmed, C.Commit)],
    ['decline', decision([S.Offered], S.Cancelled, C.Release)],
    ['cancel', decision([S.Requested, S.Confirmed], S.Cancelled, C.Release)],
  ]),
}

/** The host authenticates the actor and applies the policy against the current booking and hold in one transaction. */
export function getBookingDecisionPolicy(actor: BookingActor, action: BookingDecision): BookingDecisionPolicy | undefined {
  return actor === 'provider' || actor === 'recipient' ? policies[actor].get(action) : undefined
}

export function canRescheduleBooking(status: BookingStatus | undefined): boolean {
  return status !== undefined && reschedulable.includes(status)
}

/** The committed slot stays occupied through arrival and completion. */
export function heldBookingSlotStatus(status: BookingStatus | undefined) {
  switch (status) {
    case S.Requested:
    case S.Offered:
      return BookingSlotStatuses.Tentative
    case S.Confirmed:
    case S.Arrived:
    case S.Completed:
      return BookingSlotStatuses.Occupied
    default:
      return undefined
  }
}

export type BookingSlotStatus = typeof BookingSlotStatuses[keyof typeof BookingSlotStatuses]

/** The provider's current booking projected from its authoritative record. */
export type BookingSnapshot = Readonly<{
  reference: string
  slotReference?: string
  status: BookingStatus | undefined
  revision: number
}>

export type BookingDecisionSelection = Readonly<{
  slotReference: string
  expectedRevision: number
}>

export type BookingDecisionPlan =
  | Readonly<{ kind: 'conflict' }>
  | Readonly<{ kind: 'replay'; revision: number }>
  | Readonly<{
    kind: 'apply'
    revision: number
    status: BookingStatus
    capacity: BookingDecisionPolicy['capacity']
    expectedHoldStatus: BookingSlotStatus
  }>

/** Checks the current booking against the actor's allowed decision before the provider writes anything. */
export function planBookingDecision(
  booking: BookingSnapshot,
  selection: BookingDecisionSelection,
  policy: BookingDecisionPolicy,
): BookingDecisionPlan {
  const { expectedRevision, slotReference } = selection
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1 || expectedRevision === Number.MAX_SAFE_INTEGER
    || !slotReference || booking.slotReference !== slotReference) return { kind: 'conflict' }

  const revision = expectedRevision + 1
  if (booking.revision === revision && booking.status === policy.to) return { kind: 'replay', revision }

  const expectedHoldStatus = heldBookingSlotStatus(booking.status)
  if (booking.revision !== expectedRevision || !booking.status || !policy.from.includes(booking.status) || !expectedHoldStatus) {
    return { kind: 'conflict' }
  }

  return { kind: 'apply', revision, status: policy.to, capacity: policy.capacity, expectedHoldStatus }
}

export type BookingSlotHold = Readonly<{
  bookingReference?: string
  slotReference?: string
  status: BookingSlotStatus | undefined
}>

/** Confirms that the current slot still belongs to the booking and has the capacity state required by the plan. */
export function matchesBookingHold(
  booking: Pick<BookingSnapshot, 'reference' | 'slotReference'>,
  hold: BookingSlotHold | undefined,
  expectedHoldStatus: BookingSlotStatus,
): boolean {
  return Boolean(booking.reference && booking.slotReference
    && hold?.bookingReference === booking.reference && hold.slotReference === booking.slotReference
    && hold.status === expectedHoldStatus)
}
