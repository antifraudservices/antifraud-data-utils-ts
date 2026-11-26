// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import assert from 'node:assert/strict'
import test from 'node:test'
import * as assurance from '../dist/identity-assurance/index.js'

test('derives Latin name spellings using ICAO Doc 9303 examples and variants', () => {
  // The given name and surname are the example in Doc 9303, Appendix B.4.1.
  assert.equal(assurance.suggestIcaoLatinName('Térèsa Can\u0303on'), 'TERESA CANON')
  assert.equal(assurance.matchesIcaoLatinName('Térèsa Cañon', 'TERESA CANXXON'), true)
  assert.equal(assurance.matchesIcaoLatinName('Térèsa Cañon', 'TERESA CANON'), true)
  // Synthetic characters exercise the exact entries in section 6.A.
  assert.equal(assurance.suggestIcaoLatinName('Ça\u0301r-Ü'), 'CAR U')
  assert.equal(assurance.matchesIcaoLatinName('Çar-Ü', 'CAR UXX'), true)
  assert.equal(assurance.matchesIcaoLatinName('Çar-Ü', 'SAR U'), false)
  assert.equal(assurance.matchesIcaoLatinName('Térèsa Cañon', 'TERESA CANON OTHER'), false)
})

test('accepts document spelling for manual entry and avoids guessing unsupported readings', () => {
  // These inputs exercise exact Unicode script and manual-entry behavior.
  for (const name of ['山田 太郎', '李明', 'آزمایشی']) {
    assert.equal(assurance.suggestIcaoLatinName(name), undefined)
    assert.equal(assurance.matchesIcaoLatinName(name, 'ARBITRARY'), false)
  }
  assert.equal(assurance.normalizeDocumentRomanizedName(' Yamada  Taro '), 'YAMADA TARO')
  assert.equal(assurance.normalizeDocumentRomanizedName('Taro 2'), undefined)
  assert.equal(assurance.normalizeDocumentRomanizedName('Taro\nYamada'), undefined)
})
