import { toFhirR4 } from './fhir.mjs';

const labels = {
  es: { title: 'Vacunación verificada', date: 'Fecha', status: 'Estado', lot: 'Lote',
    details: 'Ver datos firmados', close: 'Cerrar', completed: 'Completada',
    'not-done': 'No administrada', 'entered-in-error': 'Registro erróneo' },
  en: { title: 'Verified vaccination', date: 'Date', status: 'Status', lot: 'Lot',
    details: 'View signed claims', close: 'Close', completed: 'Completed',
    'not-done': 'Not administered', 'entered-in-error': 'Entered in error' },
};

const vaccines = new Map([
  ['http://hl7.org/fhir/sid/cvx|113', { es: 'Tétanos y difteria (Td, adultos)', en: 'Tetanus and diphtheria (Td, adults)', system: 'CVX' }],
  ['http://www.whocc.no/atcvet|QI07AA02', { es: 'Rabia', en: 'Rabies', system: 'ATCvet' }],
]);

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (character) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
}

export function vaccinationPreview(credential, locale) {
  const format = new Intl.DateTimeFormat(locale, { dateStyle: 'long', timeZone: 'UTC' });
  const language = format.resolvedOptions().locale.startsWith('es') ? 'es' : 'en';
  const copy = labels[language];
  const bundle = toFhirR4(credential);
  const records = bundle.entry.filter(({ resource }) => resource.resourceType === 'Immunization');
  if (!records.length) throw new Error('Expected an Immunization to render');
  const cards = records.map(({ resource }) => {
    const [{ system, code }] = resource.vaccineCode.coding;
    const vaccine = vaccines.get(`${system}|${code}`);
    const label = vaccine?.[language] ?? code;
    const english = vaccine && language === 'es' ? ` <small lang="en">(${escapeHtml(vaccine.en)})</small>` : '';
    return `<article>
      <h2>${escapeHtml(label)}${english}</h2>
      <span class="coding">${escapeHtml(vaccine?.system ?? system)} ${escapeHtml(code)}</span>
      <dl><dt>${copy.date}</dt><dd><time datetime="${escapeHtml(resource.occurrenceDateTime)}">${format.format(new Date(resource.occurrenceDateTime))}</time></dd>
      <dt>${copy.status}</dt><dd>${copy[resource.status]}</dd>
      ${resource.lotNumber ? `<dt>${copy.lot}</dt><dd>${escapeHtml(resource.lotNumber)}</dd>` : ''}</dl>
    </article>`;
  }).join('\n');
  return `<!doctype html>
<html lang="${language}">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${copy.title}</title>
<style>
  body{font:1rem system-ui,sans-serif;line-height:1.5;background:#eff4f7;color:#172b3d;margin:0}
  main{max-width:42rem;margin:2rem auto;padding:0 1rem}
  article,dialog{background:#fff;border:1px solid #bfced8;border-radius:.8rem;padding:1.25rem;margin-block:1rem}
  h2{margin-top:0}small{font-weight:400}
  .coding{background:#d9edf3;color:#15445b;border-radius:.35rem;padding:.2rem .55rem;font-weight:600}
  dl{display:grid;grid-template-columns:auto 1fr;gap:.45rem 1.5rem;margin-bottom:0}dd{margin:0}
  button{font:inherit;background:#04556e;color:white;border:0;border-radius:.35rem;padding:.55rem .9rem;cursor:pointer}
  dialog{margin:auto;max-width:min(38rem,80vw)}dialog::backdrop{background:#122a4788}
  pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:55vh;overflow:auto}
</style>
<main>
  <h1>${copy.title}</h1>
  ${cards}
  <button type="button" id="view">${copy.details}</button>
  <dialog aria-labelledby="claims-title">
    <h2 id="claims-title">${copy.details}</h2>
    <pre tabindex="0">${escapeHtml(JSON.stringify(credential.credentialSubject, null, 2))}</pre>
    <form method="dialog"><button>${copy.close}</button></form>
  </dialog>
</main>
<script>document.getElementById('view').addEventListener('click', () => document.querySelector('dialog').showModal())</script>
</html>`;
}
