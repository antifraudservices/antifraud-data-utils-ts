import { execFile } from 'node:child_process';
import { readFile, stat } from 'node:fs/promises';
import { extname, resolve } from 'node:path';
import { promisify } from 'node:util';
import { Resvg } from '@resvg/resvg-js';
import { BinaryBitmap, DecodeHintType, HybridBinarizer, QRCodeReader, RGBLuminanceSource } from '@zxing/library';
import jsQR from 'jsqr';
import { PDFDocument } from 'pdf-lib';
import { PNG } from 'pngjs';

const run = promisify(execFile);
const maxImageBytes = 24 * 1024 * 1024;

function readQr(png) {
  if (png.length < 24 || png.readUInt32BE(16) * png.readUInt32BE(20) > 12_000_000) {
    throw new Error('PNG dimensions exceed the scan limit');
  }
  const { data, width, height } = PNG.sync.read(png);
  const pixels = new Uint8ClampedArray(data);
  // Composite transparency onto white so PNG and SVG quiet zones scan identically.
  for (let index = 0; index < pixels.length; index += 4) {
    const alpha = pixels[index + 3] / 255;
    for (let channel = 0; channel < 3; channel++) {
      pixels[index + channel] = Math.round(255 + alpha * (pixels[index + channel] - 255));
    }
    pixels[index + 3] = 255;
  }
  const result = jsQR(pixels, width, height);
  if (result) return result.data;
  const luminance = new Uint8ClampedArray(width * height);
  for (let index = 0; index < luminance.length; index++) {
    const offset = index * 4;
    luminance[index] = (306 * pixels[offset] + 601 * pixels[offset + 1] + 117 * pixels[offset + 2]) >> 10;
  }
  try {
    const bitmap = new BinaryBitmap(new HybridBinarizer(new RGBLuminanceSource(luminance, width, height)));
    return new QRCodeReader().decode(bitmap, new Map([[DecodeHintType.TRY_HARDER, true]])).getText();
  } catch {
    throw new Error('No QR symbol could be read');
  }
}

export async function scanFile(input) {
  const file = resolve(input);
  const info = await stat(file);
  if (!info.isFile() || info.size > maxImageBytes) throw new Error('Input must be a file of at most 24 MiB');
  const source = await readFile(file);
  switch (extname(file).toLowerCase()) {
    case '.png':
      return [readQr(source)];
    case '.svg': {
      const svg = source.toString('utf8');
      // Keep the supported SVG subset suitable for standalone QR artwork.
      if (/<!|<\?xml-stylesheet|\b(?:href|src)\s*=|url\s*\(|<\s*style\b/i.test(svg)) {
        throw new Error('SVG must contain inline QR artwork without external references');
      }
      const renderer = new Resvg(svg, { fitTo: { mode: 'width', value: 1200 }, font: { loadSystemFonts: false }, background: 'white' });
      if (renderer.height / renderer.width > 8) throw new Error('SVG aspect ratio exceeds the scan limit');
      return [readQr(renderer.render().asPng())];
    }
    case '.pdf': {
      const document = await PDFDocument.load(source);
      const pageCount = document.getPageCount();
      if (pageCount < 1 || pageCount > 99) throw new Error('Expected one to 99 PDF pages');
      const parts = [];
      for (let page = 1; page <= pageCount; page++) {
        try {
          const { width, height } = document.getPage(page - 1).getSize();
          const scale = Math.max(width, height) * 300 / 72 > 1600 ? ['-scale-to', '1600'] : [];
          const { stdout } = await run('pdftoppm', ['-png', '-r', '300', ...scale,
            '-f', String(page), '-l', String(page), '-singlefile', file],
          { encoding: 'buffer', maxBuffer: maxImageBytes, timeout: 10000 });
          parts.push(readQr(stdout));
        } catch (error) {
          if (error.code === 'ENOENT') throw new Error('Install Poppler to read PDFs (pdftoppm is required)');
          throw new Error(`Could not scan PDF page ${page}: ${error.message}`);
        }
      }
      return parts;
    }
    default:
      throw new Error('Supported QR file formats are PNG, SVG and PDF');
  }
}
