// Flow contract: publication identity survives revisions; public discovery shows current public versions and organization reads require both versions to authorize the scoped reader.
import assert from 'node:assert/strict'
import {test} from 'node:test'
import * as contracts from '../dist/index.js'

const notice = {
  id: 'notice-one', version: 'version-one', action: 'publish',
  publisher: 'did:web:publisher.example.invalid', organization: 'registry:example',
  jurisdiction: 'ES-MD', sector: 'public-health', topic: 'service-advisories',
  audience: {type: 'public'}, title: 'Saturday opening hours', text: 'The office opens at ten.',
  publishedAt: '2026-10-12T09:00:00.000Z', changedAt: '2026-10-12T09:00:00.000Z',
  expiresAt: '2026-10-13T09:00:00.000Z', actor: 'urn:example:staff-1',
}
const beforeExpiry = '2026-10-12T12:00:00.000Z'
const withdrawn = {...notice, action: 'withdraw', version: 'version-two', previousVersion: 'version-one',
  actor: 'urn:example:staff-2', changedAt: '2026-10-12T10:00:00.000Z'}

test('round trips one active public notice in JSON:API claims and projects it as Schema.org', () => {
  const document = contracts.buildInstitutionalPublication(notice)
  assert.equal(document.jsonapi.version, '1.1')
  assert.equal(document.data[0].id, notice.id)
  assert.ok(document.data[0].meta.claims)
  assert.equal(document.data[0].attributes, undefined)
  assert.deepEqual(contracts.readInstitutionalPublication(JSON.parse(JSON.stringify(document))), notice)
  assert.deepEqual(contracts.projectPublicSpecialAnnouncement(document, beforeExpiry), {
    '@context': 'https://schema.org', '@type': 'SpecialAnnouncement',
    identifier: notice.id, version: notice.version,
    publisher: {'@id': notice.publisher}, name: notice.title, text: notice.text,
    datePosted: notice.publishedAt, expires: notice.expiresAt, spatialCoverage: {'@type':'Place', identifier:notice.jurisdiction},
  })
})

test('keeps withdrawal evidence without projecting private, expired, future or withdrawn notices', () => {
  const make = contracts.buildInstitutionalPublication
  const project = contracts.projectPublicSpecialAnnouncement
  const record = make(withdrawn)
  assert.deepEqual(contracts.readInstitutionalPublication(record), withdrawn)
  assert.equal(project(record, beforeExpiry), undefined)
  assert.equal(project(make({...notice, audience: {type: 'organization', recipients: ['urn:example:group-1']}}), beforeExpiry), undefined)
  assert.equal(project(make(notice), notice.expiresAt), undefined)
  assert.equal(project(make(notice), '2026-10-12T08:00:00.000Z'), undefined)
  assert.equal(project(make({...notice, expiresAt: undefined}), notice.expiresAt)?.identifier, notice.id)
})

test('rejects incomplete audience, ambiguous version and invalid temporal claims', () => {
  const make = contracts.buildInstitutionalPublication
  for (const invalid of [
    {...notice, audience: {type:'organization', recipients:[]}},
    {...notice, audience: {type:'public', recipients:['urn:example:group-1']}},
    {...withdrawn, previousVersion: withdrawn.version},
    {...withdrawn, changedAt: '2026-10-11T10:00:00.000Z'},
    {...notice, expiresAt: notice.publishedAt},
  ]) assert.throws(() => make(invalid), TypeError)
  const document = JSON.parse(JSON.stringify(make(notice)))
  document.data[0].meta.claims.unknown = 'unexpected'
  assert.throws(() => contracts.readInstitutionalPublication(document), TypeError)
})

test('checks revision linkage independently from schema projection', () => {
  const make = contracts.buildInstitutionalPublication
  const validate = contracts.assertInstitutionalPublicationTransition
  const first = make(notice)
  const last = make(withdrawn)
  assert.doesNotThrow(() => validate(first, last))
  const update = make({...withdrawn, action: 'update', title: 'Opening hours revised'})
  assert.doesNotThrow(() => validate(first, update))
  assert.equal(contracts.projectPublicSpecialAnnouncement(update, beforeExpiry)?.name, 'Opening hours revised')
  assert.equal(contracts.readInstitutionalPublication(first).title, notice.title)
  for (const invalid of [
    {...withdrawn, previousVersion: 'another-version'},
    {...withdrawn, id: 'notice-two'},
    {...withdrawn, organization: 'registry:another'},
    {...withdrawn, title: 'Changed when withdrawn'},
  ]) assert.throws(() => validate(first, make(invalid)), TypeError)
  assert.throws(() => validate(last, make({...withdrawn, action: 'update', version: 'version-three',
    previousVersion: withdrawn.version, changedAt: '2026-10-12T11:00:00.000Z'})), TypeError)
})

test('restricts organization readback to the verified publisher scope and current explicit audience', () => {
  const make = contracts.buildInstitutionalPublication
  const read = contracts.readOrganizationPublicationVersion
  const group = 'urn:example:group-1'
  const employee = 'urn:example:employee-1'
  const member = 'urn:example:member-1'
  const first = make({...notice, audience: {type:'organization', recipients:[group, member]}})
  const latest = make({...withdrawn, action:'update', audience: {type:'organization', recipients:[group, employee]}})
  const {publisher, organization, jurisdiction, sector} = notice
  const scope = {publisher, organization, jurisdiction, sector}
  const selection = {current:latest, selected:first, version:notice.version, at:beforeExpiry}

  assert.equal(read({...selection, access:{...scope, recipients:[group]}})?.version, notice.version)
  assert.equal(read({...selection, current:first, access:{...scope, recipients:[member]}})?.version, notice.version)
  assert.equal(read({...selection, selected:latest, version:withdrawn.version,
    access:{...scope, recipients:[employee]}})?.version, withdrawn.version)
  assert.equal(read(selection), undefined)
  for (const access of [
    {...scope, recipients:[]}, {...scope, recipients:[employee]}, {...scope, recipients:[member]},
    {...scope, recipients:[group], organization:'registry:another'},
    {...scope, recipients:[group], publisher:'did:web:other.example.invalid'},
    {...scope, recipients:[group], jurisdiction:'ES-CT'}, {...scope, recipients:[group], sector:'health-care'},
  ]) assert.equal(read({...selection, access}), undefined)

  const access = {...scope, recipients:[group]}
  const retire = make({...withdrawn, audience:{type:'organization', recipients:[group, member]}})
  assert.equal(read({...selection, current:retire, access}), undefined)
  assert.equal(read({...selection, current:first, selected:latest, version:withdrawn.version, access}), undefined)
  assert.equal(read({...selection, selected:make({...notice, id:'unrelated', audience:{type:'organization', recipients:[group]}}), access}), undefined)
  assert.equal(read({...selection, selected:make(notice), access}), undefined)
  assert.equal(read({...selection, version:'unknown-version', access}), undefined)
  assert.equal(read({...selection, at:notice.expiresAt, access}), undefined)
  assert.equal(read({...selection, at:notice.publishedAt, access}), undefined)
})
