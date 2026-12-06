import { createHash } from 'node:crypto';
import { ImmunizationClaim } from 'fhir-data-utils-ts/claims';
import { immunizationFlatToFhirR4 } from 'fhir-data-utils-ts/converters';

const namespace = 'org.hl7.fhir.api.';
const systemUris = new Map([
  ['org.hl7.fhir.sid.cvx', 'http://hl7.org/fhir/sid/cvx'],
  ['no.whocc.atcvet', 'http://www.whocc.no/atcvet'],
]);
const statuses = new Set(['completed', 'entered-in-error', 'not-done']);
const immunizationFields = ['Date', 'Patient', 'Performer', 'Status', 'LotNumber', 'VaccineCode'];
const allowedImmunizationKeys = new Set(immunizationFields.map((field) =>
  ImmunizationClaim[field].slice('Immunization.'.length)));

function fullUrl(issuer, resource) {
  const value = createHash('sha256').update(JSON.stringify([issuer, resource.type, resource.id, resource.attributes])).digest();
  value[6] = (value[6] & 0x0f) | 0x80;
  value[8] = (value[8] & 0x3f) | 0x80;
  const hex = value.subarray(0, 16).toString('hex');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function toFhirR4(credential) {
  const document = credential.credentialSubject;
  if (document.resourceType === 'Bundle') return document;
  const entries = new Map();
  for (const resource of document.data) {
    if (entries.has(resource.id)) throw new Error(`Duplicate resource ID ${resource.id}`);
    entries.set(resource.id, { fullUrl: fullUrl(credential.iss, resource), type: resource.type });
  }

  function reference(id, types) {
    const target = entries.get(id);
    if (!target || !types.some(type => target.type === namespace + type)) throw new Error(`Invalid reference ${id}`);
    return target.fullUrl;
  }

  return {
    resourceType: 'Bundle',
    type: 'collection',
    entry: document.data.map(({ id, type, attributes }) => {
      const { fullUrl } = entries.get(id);
      if (type === namespace + 'Patient' || type === namespace + 'Organization') {
        if (Object.keys(attributes).length !== 1 || typeof attributes.identifier !== 'string' || !attributes.identifier) {
          throw new Error(`Unsupported identity claims in ${type}`);
        }
        return { fullUrl, resource: { resourceType: type.slice(namespace.length), identifier: [{ value: attributes.identifier }] } };
      }
      if (type !== namespace + 'Immunization') throw new Error(`Unsupported FHIR projection for ${type}`);
      const claims = Object.fromEntries(Object.entries(attributes).map(([key, value]) => {
        if (!allowedImmunizationKeys.has(key) || typeof value !== 'string' || !value) {
          throw new Error(`Unsupported Immunization claim ${key}`);
        }
        return [`Immunization.${key}`, value];
      }));
      const date = claims[ImmunizationClaim.Date];
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !statuses.has(claims[ImmunizationClaim.Status])) {
        throw new Error('Expected a vaccination date and FHIR Immunization status');
      }
      const parsedDate = new Date(date);
      if (!Number.isFinite(+parsedDate) || parsedDate.toISOString().slice(0, 10) !== date) {
        throw new Error('Invalid vaccination date');
      }
      const [system, code, extra] = (claims[ImmunizationClaim.VaccineCode] ?? '').split('|');
      const systemUri = systemUris.get(system);
      if (!systemUri || !code || extra !== undefined) throw new Error('Unsupported vaccine coding token');
      claims[ImmunizationClaim.VaccineCode] = `${systemUri}|${code}`;
      claims[ImmunizationClaim.Patient] = reference(claims[ImmunizationClaim.Patient], ['Patient']);
      if (claims[ImmunizationClaim.Performer]) {
        claims[ImmunizationClaim.Performer] = claims[ImmunizationClaim.Performer].split(',')
          .map((id) => reference(id.trim(), ['Organization'])).join(',');
      }
      return { fullUrl, resource: immunizationFlatToFhirR4(claims) };
    }),
  };
}
