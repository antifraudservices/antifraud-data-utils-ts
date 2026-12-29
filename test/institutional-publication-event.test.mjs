// Flow contract: a relay binds a committed public revision to a single receiving service and scope.
// A receiver reads only the exact authorized public revision and never projects a withdrawal or private content.
import assert from 'node:assert/strict'
import {test} from 'node:test'
import {generateKeyPairSync, sign} from 'node:crypto'
import * as contracts from '../dist/index.js'

const publication = {
  id: 'advisory-7', version: '1791795600', action: 'publish',
  publisher: 'did:web:publisher.example.invalid', organization: 'registry:00072',
  jurisdiction: 'ES-MD', sector: 'public-health', topic: 'service-advisories',
  audience: {type: 'public'}, title: 'Saturday opening hours', text: 'The office opens at ten.',
  publishedAt: '2026-10-12T09:00:00.000Z', changedAt: '2026-10-12T09:00:00.000Z',
  expiresAt: '2026-10-13T09:00:00.000Z', actor: 'urn:example:staff-1',
}
const delivery = {
  id: 'a79607ac-d59f-4cf2-96bc-7211bf21ae1c',
  issuer: 'did:web:gateway.example.invalid', audience: 'did:web:bff.example.invalid:portals:personal',
  network: 'test-network', subscription: 'subscription-27',
  issuedAt: '2026-10-12T09:00:01.000Z',
}
const build = (notice = publication, target = delivery) =>
  contracts.buildInstitutionalPublicationEvent(contracts.buildInstitutionalPublication(notice), target)
const parse = document => contracts.readInstitutionalPublicationEvent(JSON.parse(JSON.stringify(document)))

test('round trips a minimal claims-first event and binds the complete source selector', () => {
  const event = build()
  assert.equal(event.jsonapi.version, '1.1')
  assert.equal(event.data[0].type, 'publication-event')
  assert.deepEqual(parse(event), {
    ...delivery, publicationId: publication.id, version: publication.version, action: publication.action,
    publisher: publication.publisher, organization: publication.organization,
    jurisdiction: publication.jurisdiction, sector: publication.sector, topic: publication.topic,
  })
  assert.doesNotMatch(JSON.stringify(event), /Saturday|staff-1|opens at ten|https?:\/\//u)
  assert.throws(() => build({...publication, audience: {type: 'organization', recipients: ['urn:example:staff-1']}}), /public publication/u)
})

test('rejects foreign payload fields and invalid delivery coordinates before source discovery', () => {
  for (const target of [
    {...delivery, issuer: 'https://example.invalid'},
    {...delivery, audience: 'did:key:recipient'},
    {...delivery, audience: delivery.audience + '#key'},
    {...delivery, network: 'test'},
    {...delivery, subscription: 'multiple subscriptions'},
    {...delivery, issuedAt: '2026-10-12T08:59:59.000Z'},
    {...delivery, endpoint: 'https://unexpected.invalid'},
  ]) assert.throws(() => build(publication, target), TypeError)
  for (const mutate of [
    event => { event.data[0].meta.claims.title = 'unexpected' },
    event => { event.data[0].meta.claims['PublicationEvent.version'] = ['1791795600'] },
    event => { event.data[0].links = {self: 'https://unexpected.invalid'} },
    event => { event.included = [] },
    event => { delete event.data[0].meta.claims['PublicationEvent.audience'] },
  ]) {
    const event = JSON.parse(JSON.stringify(build()))
    mutate(event)
    assert.throws(() => contracts.readInstitutionalPublicationEvent(event), TypeError)
  }
})

test('reconciles an exact source revision and rejects different scope, private content, expiry and withdrawal', () => {
  const event = build()
  const check = (candidate, at = delivery.issuedAt, signal = event) => {
    const selected = contracts.buildInstitutionalPublication(candidate)
    return contracts.projectInstitutionalPublicationEventReadback({event: parse(signal), selected, current: selected, at})
  }
  assert.equal(check(publication)?.version, publication.version)
  for (const override of [
    {id: 'another'}, {version: 'another'}, {publisher: 'did:web:another.example.invalid'},
    {organization: 'registry:another'}, {jurisdiction: 'ES-AN'}, {sector: 'another'}, {topic: 'another'},
    {audience: {type: 'organization', recipients: ['urn:example:member']}},
  ]) assert.equal(check({...publication, ...override}), undefined)
  assert.equal(check(publication, publication.expiresAt), undefined)
  const withdrawal = {...publication, action:'withdraw', previousVersion: publication.version, version:'1791795601',
    changedAt: delivery.issuedAt}
  assert.equal(parse(build(withdrawal)).action, 'withdraw')
  assert.equal(check(withdrawal, delivery.issuedAt, build(withdrawal)), undefined)
})

test('verifies exact signed bytes with the admitted key and the receiver-owned subscription binding', async () => {
  const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'prime256v1'})
  const key = {...publicKey.export({format: 'jwk'}), kid: 'admitted-key', alg: 'ES256', use: 'sig'}
  const signature = (bytes, headers = {}) => {
    const encoded = Buffer.from(JSON.stringify({alg: 'ES256', kid: key.kid, b64: false, crit: ['b64'], ...headers}))
      .toString('base64url')
    const proof = sign('sha256', Buffer.concat([Buffer.from(encoded + '.'), bytes]), {key: privateKey, dsaEncoding: 'ieee-p1363'})
    return encoded + '..' + proof.toString('base64url')
  }
  const bytes = Buffer.from(JSON.stringify(build()))
  const proof = signature(bytes)
  const scope = {issuer: delivery.issuer, audience: delivery.audience, network: delivery.network,
    subscription: delivery.subscription, jurisdiction: publication.jurisdiction, sector: publication.sector,
    publisher: publication.publisher, organization: publication.organization, topic: publication.topic}
  const trust = {...scope, key, now: Date.parse(delivery.issuedAt) + 500, maxAgeMs: 5000}
  const admit = contracts.verifyInstitutionalPublicationEvent
  assert.equal((await admit(bytes, proof, trust)).version, publication.version)
  await assert.rejects(() => admit(Buffer.concat([bytes, Buffer.from(' ')]), proof, trust))
  await assert.rejects(() => admit(bytes, signature(bytes, {jku: 'https://unexpected.invalid/keys'}), trust))
  await assert.rejects(() => admit(bytes, signature(bytes, {kid: 'another-key'}), trust))
  await assert.rejects(() => admit(bytes, proof, {...trust, audience: 'did:web:another.example.invalid'}))
  await assert.rejects(() => admit(bytes, proof, {...trust, topic: 'another-topic'}))
  await assert.rejects(() => admit(bytes, proof, {...trust, now: trust.now + 5000}))
  await assert.rejects(() => admit(bytes, proof, {...trust, now: trust.now - 60_000}))
  const otherKey = generateKeyPairSync('ec', {namedCurve: 'prime256v1'}).publicKey
  await assert.rejects(() => admit(bytes, proof, {...trust, key: {...key, ...otherKey.export({format:'jwk'})}}))
})

test('the authoritative source suppresses an exact old version when the public head is withdrawn', () => {
  const earlier = contracts.buildInstitutionalPublication(publication)
  const update = {...publication, version: '1791795602', action: 'update', previousVersion: publication.version,
    changedAt: '2026-10-12T09:00:02.000Z', title: 'Updated hours'}
  const withdrawal = {...update, version: '1791795603', action: 'withdraw', previousVersion: update.version,
    changedAt: '2026-10-12T09:00:03.000Z'}
  const selectedEvent = parse(build())
  const now = '2026-10-12T09:00:04.000Z'
  const check = current => contracts.projectInstitutionalPublicationEventReadback({
    event: selectedEvent, selected: earlier, current: contracts.buildInstitutionalPublication(current), at: now,
  })
  assert.equal(check(update)?.version, publication.version)
  assert.equal(check(withdrawal), undefined)
  assert.equal(check({...update, organization: 'registry:unrelated'}), undefined)
})
