// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import test from 'node:test'
import assert from 'node:assert/strict'

test('exports one immutable dataset purpose catalogue with the existing workbook wire values', async () => {
  const root = await import('antifraud-data-utils-ts')
  assert.ok(root.DatasetPurposes, 'Dataset purposes must be available to package consumers')
  const { DatasetPurposes } = await import('antifraud-data-utils-ts/dataset-purposes')

  // These literals pin the existing wire format for import and catalogue metadata.
  assert.deepEqual(DatasetPurposes, { Report: 'report', Twin: 'twin' })
  assert.strictEqual(root.DatasetPurposes, DatasetPurposes)
  assert.ok(Object.isFrozen(DatasetPurposes))
})
