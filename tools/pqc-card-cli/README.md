# Post-Quantum Card CLI

Verify and read the multipart Post-Quantum Card profile with Node.js 26.
Supply one PNG or inline SVG per QR, or one QR per PDF page. Parts can arrive
in any order and across different files. PDF support requires Poppler's
`pdftoppm` on the command path. The command writes the decoded output to
standard output only after all parts and the COSE signature verify.

The package includes the synthetic human Td vaccination used in the print
trial. The PDF contains two V27-L symbols and each symbol occupies 56.30 mm
including its quiet zone at five dots per module on a true 300 dpi grid.

A V29 symbol has 133 modules per side. Its four-module quiet zone on each
side brings the printed footprint to 141 modules. At a nominal 0.4 mm per
module, a vector PDF can target 56.40 mm. At 300 dpi, a uniform raster with
each module at least 0.4 mm uses five dots per module and occupies 59.69 mm.
Allowing 0.50 mm for alignment on each side requires 60.69 mm of printable
width. At 600 dpi, ten dots per module give the same physical dimensions.
The PDF trial verifies digital raster decoding. Physical readability depends
on the printer, stock, actual print scale and scanner.
[DENSO WAVE module sizing](https://www.qrcode.com/en/howto/cell.html)

## Build and run from source

From the data-utils repository root, run:

```sh
npm ci
npm run build
cd tools/pqc-card-cli
npm ci
npm test
npm pack
```

Use the packaged executable with the included example files:

```sh
npm exec --package ./pqc-card-cli-0.1.0.tgz -- pqc-card \
  --key test/vaccination-key.json test/vaccination.pdf

npm exec --package ./pqc-card-cli-0.1.0.tgz -- pqc-card \
  --key test/vaccination-key.json --format fhir test/vaccination.pdf

npm exec --package ./pqc-card-cli-0.1.0.tgz -- pqc-card \
  --key test/vaccination-key.json --format html --locale es-ES \
  test/vaccination.pdf > vacunacion.html
```

Open the generated HTML for a dated clinical card and a modal containing the
signed JSON:API document. Use `--locale en-GB` or `--locale en-US` to choose the
English date format. The coding chip shows the source terminology and code.
The vaccine label is a presentation translation of the clinical code.

The default output is the signed JSON:API document or native FHIR Bundle.
Choose `--format jsonapi` to require JSON:API. A signed native FHIR Bundle
is returned unchanged with `--format fhir`.
`--format fhir` uses `fhir-data-utils-ts` to build an R4 collection Bundle
from the published vaccination profile. The export supports the compact
Patient and Organization identifiers and the Immunization claims in the
example. It rejects unsupported resource types and claims instead of dropping
them. Schema.org identity credentials can be read as JSON:API when they use
this envelope. Their FHIR projection is outside the current vaccination
export.

Choose the verification key from a trusted source. The fixture key trusts
only the synthetic example signer. For another issuer, supply a separately
trusted manifest with `algorithm`, hexadecimal `keyId`, and `publicJwk`.
Local verification establishes the signature against the supplied key. A
clinical portal must separately resolve issuer trust and match the signed
patient identifier to the selected individual before importing a record.
