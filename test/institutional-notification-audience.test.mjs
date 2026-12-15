// Flow contract: a subscriber opts in to an exact topic and optional publisher; delivery to a targeted area requires a matching authorized area.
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
