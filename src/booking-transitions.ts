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
