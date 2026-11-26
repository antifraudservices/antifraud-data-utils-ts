// ICAO Doc 9303, Part 3, section 6.A. The first alternatives provide a
// deterministic suggestion. An issuer can choose another listed spelling.
// https://www.icao.int/publications/documents/9303_p3_cons_en.pdf
const variants: Readonly<Record<string, readonly string[]>> = {
  Ä: ['A', 'AE'], Å: ['A', 'AA'], Ñ: ['N', 'NXX'], Ö: ['O', 'OE'], Ü: ['U', 'UE', 'UXX'],
  Æ: ['AE'], Ø: ['OE'], Þ: ['TH'], Ĳ: ['IJ'], Œ: ['OE'], ẞ: ['SS'],
}
const lettersByReplacement = {
  A: 'ÀÁÂÃĀĂĄ', C: 'ÇĆĈĊČ', D: 'ÐĎĐ', E: 'ÈÉÊËĒĔĖĘĚ', G: 'ĜĞĠĢ', H: 'ĤĦ',
  I: 'ÌÍÎÏĨĪĬĮİ', J: 'Ĵ', K: 'Ķ', L: 'ĹĻĽĿŁ', N: 'ŃŅŇŊ', O: 'ÒÓÔÕŌŎŐ',
  R: 'ŔŖŘ', S: 'ŚŜŞŠ', T: 'ŢŤŦ', U: 'ÙÚÛŨŪŬŮŰŲ', W: 'Ŵ', Y: 'ÝŶŸ', Z: 'ŹŻŽ',
}
const singleReplacements = new Map(Object.entries(lettersByReplacement).flatMap(([letter, characters]) =>
  Array.from(characters, character => [character, letter] as const),
))

function latinNameAlternatives(value: string): readonly (readonly string[])[] | undefined {
  const normalized = value.normalize('NFC').replace(/[’']/g, '').replace(/[-‐‑]/g, ' ').replace(/ +/g, ' ').trim()
  if (!normalized || !/^[\p{Script=Latin} ]+$/u.test(normalized)) return undefined
  const parts: (readonly string[])[] = []
  for (const character of normalized) {
    const upper = character === 'ß' ? 'ẞ' : character.toUpperCase()
    const plain = singleReplacements.get(upper)
    const values = variants[upper] ?? (plain ? [plain] : /^[A-Z ]$/.test(upper) ? [upper] : undefined)
    if (!values) return undefined
    parts.push(values)
  }
  return parts
}

/** Normalize a manually transcribed A-Z name. The result does not authenticate the document. */
export function normalizeDocumentRomanizedName(value: string): string | undefined {
  const normalized = value.replace(/^ +| +$/g, '').replace(/ +/g, ' ')
  return /^[A-Za-z]+(?:[ '\-][A-Za-z]+)*$/.test(normalized) ? normalized.toUpperCase() : undefined
}

/** Suggest a spelling for name parts covered by section 6.A. Spaces are for display, not MRZ encoding. */
export function suggestIcaoLatinName(value: string): string | undefined {
  return latinNameAlternatives(value)?.map(options => options[0]).join('')
}

/** Check a spelling against the listed alternatives without enumerating every combination. */
export function matchesIcaoLatinName(original: string, proposed: string): boolean {
  const candidate = normalizeDocumentRomanizedName(proposed)
  const alternatives = latinNameAlternatives(original)
  if (!candidate || !alternatives) return false
  let offsets = new Set([0])
  for (const choices of alternatives) {
    const next = new Set<number>()
    for (const offset of offsets) {
      for (const choice of choices) {
        if (candidate.startsWith(choice, offset)) next.add(offset + choice.length)
      }
    }
    if (!next.size) return false
    offsets = next
  }
  return offsets.has(candidate.length)
}
