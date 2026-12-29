// Flow contract: resolve each Communication's file and work references from the DIDComm envelope.
// A neutral message can carry a calendar file alongside a separate index read. Reject attachment
// reassignment, unresolved references, nested binary payloads and malformed operation documents.
import assert from 'node:assert/strict'
import test from 'node:test'
import * as contracts from '../dist/didcomm-contracts.js'
import {createHash} from 'node:crypto'
import {buildDidCommInlineBinaryAttachment, buildDidCommLinkedBinaryAttachment,
  buildSha3_384EvidenceContentIdFromDigest} from '../dist/index.js'

const calendar = Buffer.from([
  'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Example//Appointments//EN', 'BEGIN:VEVENT',
  'UID:appointment-1@example.invalid', 'DTSTAMP:20261229T120000Z', 'DTSTART:20270104T150000Z',
  'DTEND:20270104T153000Z', 'SUMMARY:Appointment', 'END:VEVENT', 'END:VCALENDAR', '',
].join('\r\n'))
const file = buildDidCommInlineBinaryAttachment({id: 'calendar', mediaType: 'text/calendar', bytes: calendar})
const reference = id => ({type: 'Attachment', id})
const operation = {type: 'DigitalDocument', id: 'invoice-original', meta: {request: {method: 'GET', operation: 'verify-invoice'}}}
const work = {id: 'work', media_type: 'application/vnd.api+json', data: {json: {jsonapi: {version: '1.1'}, data: [operation]}}}
const message = {type: 'Communication', id: 'message', meta: {claims: {'https://schema.org/text': 'Your appointment'}},
  relationships: {attachments: {data: [reference(file.id)]}}}
const indexUpdate = {type: 'Communication', id: 'index-request', relationships: {operationDocument: {data: reference(work.id)}}}
const envelope = () => structuredClone({body: {jsonapi: {version: '1.1'}, data: [message, indexUpdate]}, attachments: [file, work]})

test('keeps the message and exact calendar separate from the enclosed index read', () => {
  const [delivery, index] = contracts.readDidCommCommunicationBatch(envelope())
  assert.deepEqual(delivery.communication, message)
  assert.deepEqual(delivery.operations, [])
  assert.equal(delivery.attachments[0].media_type, 'text/calendar')
  assert.deepEqual(Buffer.from(delivery.attachments[0].data.base64, 'base64url'), calendar)
  assert.deepEqual(index.communication, indexUpdate)
  assert.deepEqual(index.attachments, [])
  assert.deepEqual(index.operations, [operation])
})

test('preserves a governed link and digest without fetching or changing the referenced bytes', () => {
  const digest = createHash('sha3-384').update(calendar).digest()
  const linked = buildDidCommLinkedBinaryAttachment({id: file.id, mediaType: file.media_type, contentSize: calendar.length,
    contentId: buildSha3_384EvidenceContentIdFromDigest(digest), digestAlgorithm: 'sha3-384', digest: digest.toString('base64'),
    contentUrl: 'https://files.example.invalid/appointment'})
  const input = envelope()
  input.attachments[0] = linked
  assert.deepEqual(contracts.readDidCommCommunicationBatch(input)[0].attachments, [linked])
})

test('rejects duplicate, missing, orphaned and cross-Communication attachment references', () => {
  const changes = [
    input => input.attachments.push(input.attachments[0]),
    input => input.attachments.pop(),
    input => input.body.data[1].relationships.attachments = {data: [reference(file.id)]},
    input => input.body.data[0].relationships.attachments.data.push(reference(file.id)),
    input => input.attachments.push({...file, id: 'orphan'}),
    input => input.body.data[1].id = message.id,
  ]
  for (const change of changes) {
    const input = envelope()
    change(input)
    assert.throws(() => contracts.readDidCommCommunicationBatch(input), /Invalid Communication batch:/u)
  }
})

test('rejects FHIR-only nesting, the wrong attachment representation and arbitrary work methods', () => {
  const changes = [
    input => input.body.data[0].payload = [{contentAttachment: {data: file.data.base64}}],
    input => input.body.attachments = [file],
    input => input.attachments[0].data.json = {other: 'representation'},
    input => input.attachments[1].media_type = 'application/fhir+json',
    input => input.attachments[1].data.json.data[0].meta.request.method = 'CONNECT',
    input => input.attachments[1].data.json.data[0].meta.request.url = 'https://another-service.example.invalid/',
    input => input.attachments[1].data.json.data = [],
  ]
  for (const change of changes) {
    const input = envelope()
    change(input)
    assert.throws(() => contracts.readDidCommCommunicationBatch(input), /Invalid Communication batch:/u)
  }
})

test('accepts a text-only Communication and rejects explicit null collections', () => {
  const note = {type: 'Communication', id: 'note', meta: {claims: {'https://schema.org/text': 'Appointment updated'}}}
  const input = {body: {data: [note]}}
  assert.deepEqual(contracts.readDidCommCommunicationBatch(input), [{communication: note, attachments: [], operations: []}])
  assert.throws(() => contracts.readDidCommCommunicationBatch({...input, attachments: null}), /Invalid Communication batch:/u)
  assert.throws(() => contracts.readDidCommCommunicationBatch({body: {data: [{...note, relationships: null}]}}),
    /Invalid Communication batch:/u)
})
