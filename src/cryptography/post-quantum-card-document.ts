// Copyright 2026 Antifraud Services Inc. under the Apache License, Version 2.0.

export function readSignedCardDocument(subject: unknown): Record<string, unknown> {
  if (!isRecord(subject)) throw new Error('Expected a signed clinical document')
  const jsonApi = Object.hasOwn(subject, 'data')
  const wrappedFhir = Object.hasOwn(subject, 'fhirBundle')
  const directFhir = subject.resourceType === 'Bundle'
  if (Number(jsonApi) + Number(wrappedFhir) + Number(directFhir) > 1) {
    throw new Error('Ambiguous signed document format')
  }
  if (directFhir || wrappedFhir) {
    const bundle = directFhir ? subject : subject.fhirBundle
    if (!isRecord(bundle) || bundle.resourceType !== 'Bundle' ||
        !['collection', 'document'].some(type => bundle.type === type) ||
        !Array.isArray(bundle.entry) || !bundle.entry.length ||
        !bundle.entry.every(entry => isRecord(entry) && isRecord(entry.resource) &&
          typeof entry.resource.resourceType === 'string')) {
      throw new Error('Expected a signed FHIR collection or document Bundle')
    }
    return bundle
  }
  if (!Array.isArray(subject.data) || !subject.data.length || !subject.data.every(entry =>
    isRecord(entry) && typeof entry.type === 'string' && typeof entry.id === 'string' && isRecord(entry.attributes))) {
    throw new Error('Expected a signed JSON:API resource document')
  }
  return subject
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}
