# Versioned booking decisions

A provider selects a decision policy after authenticating the provider or
recipient and checking their authority over the booking. The decision planner
takes the provider’s current booking snapshot, the requested slot and revision,
and that policy. Booking references are opaque application identifiers.
Consumers can map them to a service inspection, a facility visit or a FHIR
Appointment without changing the decision rules.

- `conflict` means the selected slot, revision or current status cannot support
  the requested change. Preserve the current booking and its hold.
- `replay` returns the current resulting status at the immediately following
  revision for the same slot. Return the persisted booking without repeating
  the booking, capacity or notification writes.
- `apply` supplies the next revision, resulting booking status, expected
  current hold state and capacity effect. Check the authoritative hold against
  the exact booking and slot with `matchesBookingHold`. Then apply any provider
  rules such as offer expiry and commit the booking and capacity together.

The provider owns authentication, storage transactions and delivery of notices.
Read the booking and the hold in the transaction that applies the plan. The
matching function checks the identifiers and capacity state supplied by that
transaction. Check any persisted hold lifecycle state when producing the
snapshot, and pass an absent hold for a released or inactive record.
