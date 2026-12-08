#!/usr/bin/env node
/**
 * Generate every GoSQLX brand asset from the single geometry source
 * src/components/brand/mark.json (#661).
 *
 *   node scripts/gen-brand-assets.mjs           write all assets
 *   node scripts/gen-brand-assets.mjs --check   fail if any committed asset is out of date
 *
 * SVGs are compared byte-for-byte. Rasters (PNG/ICO) are compared by decoded pixels
 * with a small tolerance, because PNG encoders differ across platforms and sharp
 * versions while the image itself does not.
 *
 * --check also fails if the mascot (public/images/logo.webp) is referenced anywhere
 * other than the 404 page: the mark is the logo, the mascot is an illustration (#661).
 *
 * Outputs:
 *   src/app/icon.svg                  browser tab icon: rounded tile, green mark
 *   src/app/favicon.ico               16/32/48 px PNG-in-ICO, same rounded tile
 *   src/app/apple-icon.png            180 px, square full-bleed tile (iOS applies its own mask)
 *   public/icons/icon-{192,512}.png   manifest icons, square tile, mark inside the maskable safe zone
 *   ../.github/assets/mark.svg                README logo: the tab tile, legible on light and dark pages
 *   ../vscode-extension/images/icon.png          256 px rounded tile (Marketplace icon, min 128 px)
 *   ../plugins/gosqlx/.claude-plugin/icon.png    512 px rounded tile (Claude plugin directory icon)
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';

const WEB = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const MARK = JSON.parse(fs.readFileSync(path.join(WEB, 'src/components/brand/mark.json'), 'utf8'));
const V = MARK.viewBox;
const C = MARK.colors;

/** The mark's shapes in a given colour, in the mark's own 0..V coordinate space. */
function shapes(color) {
  const fills = MARK.fills.map((d) => `<path d="${d}"/>`).join('');
  return `<g fill="${color}"><path d="${MARK.ring.d}" fill="none" stroke="${color}" stroke-width="${MARK.ring.strokeWidth}"/>${fills}</g>`;
}


/**
 * Mark on a solid tile. `pad` is the fraction of the tile left empty on each side;
 * `radius` is the corner radius as a fraction of the tile (0 = square).
 */
function tileSvg({ pad, radius }) {
  const size = V / (1 - 2 * pad);
  const off = (size - V) / 2;
  const r = radius * size;
  const fmt = (n) => Number(n.toFixed(3));
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${fmt(size)} ${fmt(size)}">` +
    `<rect width="${fmt(size)}" height="${fmt(size)}" rx="${fmt(r)}" fill="${C.tile}"/>` +
    `<g transform="translate(${fmt(off)} ${fmt(off)})">${shapes(C.onTile)}</g></svg>\n`
  );
}

// Rounded tile for browser tabs; square tiles where the platform applies its own mask.
// pad 0.125 keeps the ring (radius 15/32 of the mark) inside the maskable 40% safe circle.
const TAB = tileSvg({ pad: 0.09, radius: 0.22 });
const SQUARE = tileSvg({ pad: 0.125, radius: 0 });

const SVG_OUTPUTS = [
  ['src/app/icon.svg', TAB],
  ['../.github/assets/mark.svg', TAB],
];
const PNG_OUTPUTS = [
  ['src/app/apple-icon.png', SQUARE, 180],
  ['public/icons/icon-192.png', SQUARE, 192],
  ['public/icons/icon-512.png', SQUARE, 512],
  ['../vscode-extension/images/icon.png', TAB, 256],
  ['../plugins/gosqlx/.claude-plugin/icon.png', TAB, 512],
];
const ICO_OUTPUT = ['src/app/favicon.ico', TAB, [16, 32, 48]];

function renderPng(svg, size) {
  return sharp(Buffer.from(svg), { density: 72 * Math.ceil((size / V) * 4) })
    .resize(size, size)
    .ensureAlpha()
    .png({ compressionLevel: 9 })
    .toBuffer();
}

/** PNG-in-ICO container (supported by every browser since IE Vista-era). */
function buildIco(pngs, sizes) {
  const header = Buffer.alloc(6 + 16 * pngs.length);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(pngs.length, 4);
  let offset = header.length;
  pngs.forEach((png, i) => {
    const e = 6 + 16 * i;
    header.writeUInt8(sizes[i] >= 256 ? 0 : sizes[i], e);
    header.writeUInt8(sizes[i] >= 256 ? 0 : sizes[i], e + 1);
    header.writeUInt16LE(1, e + 4); // colour planes
    header.writeUInt16LE(32, e + 6); // bits per pixel
    header.writeUInt32LE(png.length, e + 8);
    header.writeUInt32LE(offset, e + 12);
    offset += png.length;
  });
  return Buffer.concat([header, ...pngs]);
}

/** Split a PNG-in-ICO into its PNG entries. */
function readIco(buf) {
  const n = buf.readUInt16LE(4);
  return Array.from({ length: n }, (_, i) => {
    const e = 6 + 16 * i;
    return buf.subarray(buf.readUInt32LE(e + 12), buf.readUInt32LE(e + 12) + buf.readUInt32LE(e + 8));
  });
}

/** Mean absolute channel difference (0-255) between two images of the same size. */
async function pixelDiff(a, b) {
  const [ra, rb] = await Promise.all([a, b].map((x) => sharp(x).ensureAlpha().raw().toBuffer({ resolveWithObject: true })));
  if (ra.info.width !== rb.info.width || ra.info.height !== rb.info.height) return Infinity;
  let sum = 0;
  for (let i = 0; i < ra.data.length; i++) sum += Math.abs(ra.data[i] - rb.data[i]);
  return sum / ra.data.length;
}

// The mascot is allowed only here; every other logo slot uses the mark.
const MASCOT = 'logo.webp';
const MASCOT_ALLOWED = new Set(['website/src/app/not-found.tsx']);

/** Tracked files (outside release notes) that reference the mascot without being allowed to. */
function strayMascotRefs() {
  const args = ['grep', '-lI', '--fixed-strings', MASCOT, '--', '.', ':!CHANGELOG.md', ':!changelog.d', ':!website/scripts/gen-brand-assets.mjs'];
  let out = '';
  try {
    out = execFileSync('git', args, { cwd: path.join(WEB, '..'), encoding: 'utf8' });
  } catch (err) {
    if (err.status !== 1) throw err; // 1 = no matches; anything else is a real failure
  }
  return out.split('\n').filter((f) => f && !MASCOT_ALLOWED.has(f));
}

/** README images rebuilt by .github/assets/build-demo.sh and build-format-image.sh; ImgBot must skip them too. */
const SCRIPT_GENERATED_README_IMAGES = [
  '.github/assets/demo.gif',
  '.github/assets/format-before-after.png',
  '.github/assets/format-before-after-dark.png',
];

/**
 * Generated assets ImgBot would rewrite. Its edits fail the byte-exact SVG check and are lost on
 * the next gen:brand, so every output must be listed in ../.imgbotconfig ignoredFiles. Accepted
 * entries: the exact repo-relative path, its folder followed by a single-star wildcard, or an
 * extension pattern (star-dot-ext, or the same prefixed with a double-star folder wildcard).
 */
function imgbotUnignored() {
  const ignored = new Set(JSON.parse(fs.readFileSync(new URL('../../.imgbotconfig', import.meta.url), 'utf8')).ignoredFiles ?? []);
  const repo = path.join(WEB, '..');
  const outputs = [
    // .imgbotconfig uses forward slashes; path.relative returns backslashes on Windows.
    ...[...SVG_OUTPUTS, ...PNG_OUTPUTS, ICO_OUTPUT].map(([f]) => path.relative(repo, path.join(WEB, f)).split(path.sep).join('/')),
    ...SCRIPT_GENERATED_README_IMAGES,
  ];
  const covered = (f) => [f, `${path.posix.dirname(f)}/*`, `*${path.posix.extname(f)}`, `**/*${path.posix.extname(f)}`].some((g) => ignored.has(g));
  return outputs.filter((f) => !covered(f));
}

const MAX_MEAN_DIFF = 2; // out of 255; anti-aliasing noise only

async function main() {
  const check = process.argv.includes('--check');
  const stale = [];
  const abs = (p) => path.join(WEB, p);

  for (const [file, svg] of SVG_OUTPUTS) {
    if (check) {
      if (!fs.existsSync(abs(file)) || fs.readFileSync(abs(file), 'utf8') !== svg) stale.push(file);
    } else fs.writeFileSync(abs(file), svg);
  }

  for (const [file, svg, size] of PNG_OUTPUTS) {
    const png = await renderPng(svg, size);
    if (check) {
      if (!fs.existsSync(abs(file)) || (await pixelDiff(png, fs.readFileSync(abs(file)))) > MAX_MEAN_DIFF) stale.push(file);
    } else {
      fs.mkdirSync(path.dirname(abs(file)), { recursive: true });
      fs.writeFileSync(abs(file), png);
    }
  }

  const [icoFile, icoSvg, icoSizes] = ICO_OUTPUT;
  const icoPngs = await Promise.all(icoSizes.map((s) => renderPng(icoSvg, s)));
  if (check) {
    const current = fs.existsSync(abs(icoFile)) ? readIco(fs.readFileSync(abs(icoFile))) : [];
    const diffs = current.length === icoPngs.length ? await Promise.all(icoPngs.map((p, i) => pixelDiff(p, current[i]))) : [Infinity];
    if (diffs.some((d) => d > MAX_MEAN_DIFF)) stale.push(icoFile);
  } else fs.writeFileSync(abs(icoFile), buildIco(icoPngs, icoSizes));

  if (check) {
    const stray = strayMascotRefs();
    if (stray.length) {
      console.error(`The mascot (${MASCOT}) is only for the 404 page; use the mark (src/components/brand/Mark.tsx or the generated icons) in:\n  ${stray.join('\n  ')}`);
      process.exit(1);
    }
    const unignored = imgbotUnignored();
    if (unignored.length) {
      console.error(`Generated assets must be listed in .imgbotconfig ignoredFiles:\n  ${unignored.join('\n  ')}`);
      process.exit(1);
    }
    if (stale.length) {
      console.error(`Brand assets are out of date with src/components/brand/mark.json:\n  ${stale.join('\n  ')}\nRun: cd website && npm run gen:brand`);
      process.exit(1);
    }
    console.log(`Brand assets in sync (${SVG_OUTPUTS.length + PNG_OUTPUTS.length + 1} files).`);
  } else {
    console.log(`Wrote ${SVG_OUTPUTS.length + PNG_OUTPUTS.length + 1} brand assets from mark.json.`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
