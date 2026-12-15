// Flow contract: a subscriber opts in to an exact topic and optional publisher; delivery to a targeted area requires a matching authorized area. Verified CAP messages keep issuer, area and revision references bound to that audience.
import test from 'node:test'
import assert from 'node:assert/strict'
import * as contracts from '../dist/index.js'

const topic = 'https://example.invalid/topics/one'
const publisher = 'did:web:example.invalid'
const audience = {topic, publisher}
const matches = (subscriptions, event = audience, recipientAreas = []) =>
  contracts.matchesInstitutionalNotificationAudience({subscriptions, audience: event, recipientAreas})

test('matches explicit topic and publisher choices by exact identifier', () => {
  assert.equal(matches([]), false)
  assert.equal(matches([{topic: topic + '/other'}]), false)
  assert.equal(matches([{topic}]), true)
  assert.equal(matches([{topic, publisher: 'did:web:foreign.example.invalid'}]), false)
  assert.equal(matches([{topic, publisher}]), true)
  assert.equal(matches([{topic, publisher: ''}]), false)
})

test('matches one authorized target area and rejects unknown, ambiguous and adjacent areas', () => {
  const targetAreas = ['building-a/floor-4', 'building-a/floor-5', 'building-a/floor-6']
  const targeted = {...audience, targetAreas}
  const subscriptions = [{topic, publisher}]
  assert.equal(matches(subscriptions, targeted), false)
  assert.equal(matches(subscriptions, targeted, ['building-a']), false)
  assert.equal(matches(subscriptions, targeted, ['building-b/floor-5', 'building-a/floor-7']), false)
  assert.equal(matches(subscriptions, targeted, ['building-a/floor-5']), true)
  assert.equal(matches(subscriptions, {...audience, targetAreas: []}, targetAreas), false)
})

const capAuthority = {
  publisher, sender: 'dispatch@municipality.example.invalid', status: 'Test',
  topic, areaCodeName: 'urn:example:venue-zone',
}
const capSent = '2026-12-15T10:00:00Z'
const capExpiry = '2026-12-15T10:30:00Z'
const exerciseAreas = ['venue-a/floor-4', 'venue-a/floor-5', 'venue-a/floor-6']
const exercise = {
  identifier: 'venue-exercise-1', sender: capAuthority.sender, sent: capSent,
  status: 'Test', msgType: 'Alert', scope: 'Public',
  info: [{language: 'en-US', category: ['Fire'], event: 'Venue evacuation exercise',
    urgency: 'Immediate', severity: 'Severe', certainty: 'Observed', headline: 'Synthetic venue alert', expires: capExpiry,
    area: [{areaDesc: 'Floors four through six', geocode: exerciseAreas.map(value => ({valueName: capAuthority.areaCodeName, value}))}],
  }],
}

test('projects a verified CAP exercise to exact venue-area subscriptions without coordinates', () => {
  const notice = contracts.projectVerifiedCapNotice({alert: exercise, authority: capAuthority, locale: 'en-US'})
  assert.deepEqual(notice.audience, {topic, publisher, targetAreas: exerciseAreas})
  assert.equal(notice.expiresAt, '2026-12-15T10:30:00.000Z')
  assert.deepEqual({event: notice.event, categories: notice.categories, urgency: notice.urgency, severity: notice.severity, certainty: notice.certainty},
    {event: 'Venue evacuation exercise', categories: ['Fire'], urgency: 'Immediate', severity: 'Severe', certainty: 'Observed'})
  const subscriptions = [{publisher, topic}]
  assert.equal(matches(subscriptions, notice.audience, ['venue-a/floor-5']), true)
  assert.equal(matches(subscriptions, notice.audience, ['venue-a/floor-3', 'venue-a/floor-7', 'venue-b/floor-5']), false)
  assert.equal(matches(subscriptions, notice.audience, []), false)
})

test('rejects foreign, restricted, malformed and unregistered CAP signals', () => {
  for (const invalid of [{...exercise, sender: 'foreign@example.invalid'}, {...exercise, status: 'Actual'},
    {...exercise, scope: 'Restricted'},
    {...exercise, info: [{...exercise.info[0], expires: '2027-02-31T10:30:00Z'}]},
    {...exercise, info: [{...exercise.info[0], area: [{areaDesc: 'Unbound', geocode: [{valueName: 'unknown', value: 'venue-a/floor-5'}]}]}]},
  ]) assert.throws(() => contracts.projectVerifiedCapNotice({alert: invalid, authority: capAuthority, locale: 'en-US'}), /cap_/)
})

test('binds a CAP cancellation to the originating institution and referenced edition', () => {
  const cancel = {...exercise, identifier: 'venue-exercise-cancellation', msgType: 'Cancel',
    sent: '2026-12-15T10:05:00Z', references: `${capAuthority.sender},${exercise.identifier},${capSent}`, info: undefined}
  const projected = contracts.projectVerifiedCapNotice({alert: cancel, authority: capAuthority, locale: 'en-US'})
  assert.equal(projected.kind, 'Cancel')
  assert.deepEqual(projected.references, [{sender: capAuthority.sender, identifier: exercise.identifier, sentAt: '2026-12-15T10:00:00.000Z'}])
  assert.throws(() => contracts.projectVerifiedCapNotice({alert: {...cancel, references: `foreign@example.invalid,${exercise.identifier},${capSent}`}, authority: capAuthority, locale: 'en-US'}), /cap_/)
})

test('matches registered municipality, parking, venue and corridor zones without precision coordinates', () => {
  const scenarios = [
    ['municipality-example', 'municipality-neighbour'],
    ['garage-a/level-2', 'garage-a/level-3'],
    ['sports-venue-a/section-east', 'sports-venue-a/section-west'],
    ['main-street/segment-north', 'parallel-street/segment-north'],
    ['example-road/km-12', 'example-road/km-13'],
  ]
  for (const [area, adjacent] of scenarios) {
    const notice = contracts.projectVerifiedCapNotice({alert: {...exercise, info: [{...exercise.info[0],
      area: [{areaDesc: area, geocode: [{valueName: capAuthority.areaCodeName, value: area}]}],
    }]}, authority: capAuthority})
    assert.equal(matches([{publisher, topic}], notice.audience, [area]), true)
    assert.equal(matches([{publisher, topic}], notice.audience, [adjacent]), false)
    assert.equal(matches([{publisher, topic}], notice.audience, []), false)
  }
})


test('retains the official weather category and priority fields on a synthetic One Health notice', () => {
  const weather = {...exercise, identifier: 'regional-weather-exercise', info: [{...exercise.info[0],
    headline: 'Synthetic weather advisory', category: ['Met', 'Env'], event: 'Severe weather exercise',
    urgency: 'Expected', severity: 'Moderate', certainty: 'Likely',
    area: [{areaDesc: 'Test municipality', geocode: [{valueName: capAuthority.areaCodeName, value: 'municipality-example'}]}],
  }]};
  const notice = contracts.projectVerifiedCapNotice({alert: weather, authority: capAuthority})
  assert.deepEqual(notice.categories, ['Met', 'Env'])
  assert.equal(notice.severity, 'Moderate')
  assert.equal(matches([{publisher, topic}], notice.audience, ['municipality-example']), true)
})
