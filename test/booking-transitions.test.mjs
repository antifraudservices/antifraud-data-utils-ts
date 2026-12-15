// Flow contract: a service provider and recipient follow the same booking and slot-hold policies for any service. Forbidden decisions preserve capacity and the current booking.
import assert from 'node:assert/strict'
import test from 'node:test'

const { BookingStatuses: S, BookingSlotStatuses: Slot, BookingCapacityEffects: Capacity, getBookingDecisionPolicy,
  heldBookingSlotStatus, canRescheduleBooking } = await import('../dist/index.js')
import { getBookingDecisionPolicy as leafPolicy } from 'antifraud-data-utils-ts/booking-transitions'

test('preserves capacity across a service inspection request, acceptance, arrival and completion', () => {
  assert.equal(leafPolicy, getBookingDecisionPolicy)
  const accept = getBookingDecisionPolicy('provider', 'accept')
  assert.deepEqual(accept, { from: [S.Requested], to: S.Confirmed, capacity: Capacity.Commit })
  assert.equal(heldBookingSlotStatus(S.Requested), Slot.Tentative)
  assert.equal(heldBookingSlotStatus(S.Confirmed), Slot.Occupied)
  assert.deepEqual(getBookingDecisionPolicy('provider', 'arrive'), {
    from: [S.Confirmed], to: S.Arrived, capacity: Capacity.Keep,
  })
  assert.equal(heldBookingSlotStatus(S.Arrived), Slot.Occupied)
  assert.deepEqual(getBookingDecisionPolicy('provider', 'complete'), {
    from: [S.Arrived], to: S.Completed, capacity: Capacity.Keep,
  })
  assert.equal(heldBookingSlotStatus(S.Completed), Slot.Occupied)
})

test('only the intended side can accept or decline a proposal', () => {
  assert.deepEqual(getBookingDecisionPolicy('recipient', 'accept'), {
    from: [S.Offered], to: S.Confirmed, capacity: Capacity.Commit,
  })
  assert.deepEqual(getBookingDecisionPolicy('recipient', 'decline'), {
    from: [S.Offered], to: S.Cancelled, capacity: Capacity.Release,
  })
  assert.equal(getBookingDecisionPolicy('provider', 'decline'), undefined)
  assert.equal(getBookingDecisionPolicy('recipient', 'arrive'), undefined)
  assert.equal(getBookingDecisionPolicy('recipient', 'complete'), undefined)
  assert.equal(getBookingDecisionPolicy('recipient', 'constructor'), undefined)
  assert.equal(getBookingDecisionPolicy('__proto__', 'accept'), undefined)
})

test('cancellation and rescheduling preserve the distinction between a hold and a completed booking', () => {
  assert.deepEqual(getBookingDecisionPolicy('provider', 'cancel'), {
    from: [S.Requested, S.Offered, S.Confirmed], to: S.Cancelled, capacity: Capacity.Release,
  })
  assert.deepEqual(getBookingDecisionPolicy('recipient', 'cancel'), {
    from: [S.Requested, S.Confirmed], to: S.Cancelled, capacity: Capacity.Release,
  })
  assert.deepEqual(Object.values(S).filter(canRescheduleBooking), [S.Requested, S.Offered, S.Confirmed])
  assert.equal(heldBookingSlotStatus(S.Offered), Slot.Tentative)
  assert.equal(heldBookingSlotStatus(S.Cancelled), undefined)
  assert.ok(Object.isFrozen(getBookingDecisionPolicy('recipient', 'cancel').from))
})
