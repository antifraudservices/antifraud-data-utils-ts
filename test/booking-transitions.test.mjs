// Flow contract: a service provider and recipient follow the same booking and slot-hold policies for any service. A non-health inspection uses the same exact-slot, revision and hold checks. Conflicts and replays leave capacity and the current booking untouched.
import assert from 'node:assert/strict'
import test from 'node:test'

const { BookingStatuses: S, BookingSlotStatuses: Slot, BookingCapacityEffects: Capacity, getBookingDecisionPolicy,
  heldBookingSlotStatus, canRescheduleBooking, planBookingDecision, matchesBookingHold } = await import('../dist/index.js')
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


test('runs an inspection booking from offer through completion with exact revision and slot ownership', () => {
  const inspectionSlot = 'inspection-window-09'
  let booking = { reference: 'evidence-inspection', slotReference: inspectionSlot, status: S.Offered, revision: 1 }
  let hold = { bookingReference: booking.reference, slotReference: inspectionSlot, status: Slot.Tentative }

  const accept = getBookingDecisionPolicy('recipient', 'accept')
  const proposal = { slotReference: inspectionSlot, expectedRevision: 1 }
  const plan = planBookingDecision(booking, proposal, accept)
  assert.deepEqual(plan, {
    kind: 'apply', revision: 2, status: S.Confirmed, capacity: Capacity.Commit, expectedHoldStatus: Slot.Tentative,
  })
  assert.equal(matchesBookingHold(booking, hold, plan.expectedHoldStatus), true)
  for (const foreign of [
    { ...hold, bookingReference: 'other-inspection' },
    { ...hold, slotReference: 'inspection-window-10' },
    { ...hold, status: Slot.Occupied },
    undefined,
  ]) {
    assert.equal(matchesBookingHold(booking, foreign, plan.expectedHoldStatus), false)
  }
  assert.deepEqual(planBookingDecision(booking, { ...proposal, slotReference: 'inspection-window-10' }, accept), { kind: 'conflict' })
  assert.deepEqual(planBookingDecision(booking, { ...proposal, expectedRevision: 2 }, accept), { kind: 'conflict' })

  booking = { ...booking, status: plan.status, revision: plan.revision }
  hold = { ...hold, status: Slot.Occupied }
  assert.deepEqual(planBookingDecision(booking, proposal, accept), { kind: 'replay', revision: 2 })
  assert.deepEqual(planBookingDecision(booking, { ...proposal, slotReference: 'inspection-window-10' }, accept), { kind: 'conflict' })

  const cancelled = planBookingDecision(booking, { ...proposal, expectedRevision: 2 }, getBookingDecisionPolicy('recipient', 'cancel'))
  assert.deepEqual(cancelled, { kind: 'apply', revision: 3, status: S.Cancelled, capacity: Capacity.Release, expectedHoldStatus: Slot.Occupied })
  assert.equal(matchesBookingHold(booking, hold, cancelled.expectedHoldStatus), true)

  for (const decision of ['arrive', 'complete']) {
    const step = planBookingDecision(booking, { ...proposal, expectedRevision: booking.revision }, getBookingDecisionPolicy('provider', decision))
    assert.equal(step.kind, 'apply')
    assert.equal(matchesBookingHold(booking, hold, step.expectedHoldStatus), true)
    assert.equal(step.capacity, Capacity.Keep)
    booking = { ...booking, status: step.status, revision: step.revision }
  }
  assert.equal(booking.status, S.Completed)
  assert.equal(hold.status, Slot.Occupied)
  assert.deepEqual(planBookingDecision(booking, { ...proposal, expectedRevision: booking.revision }, getBookingDecisionPolicy('recipient', 'cancel')), { kind: 'conflict' })
})
