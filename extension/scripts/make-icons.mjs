// make-icons.mjs - draws a plain shield and writes icons/icon{16,32,48,128}.png.
// No libraries: a tiny PNG encoder using node's built-in zlib.
// Run: npm run icons   (the PNGs are committed, you rarely need to re-run).
import { deflateSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const outDir = join(dirname(fileURLToPath(import.meta.url)), "..", "icons");

// --- PNG encoder -----------------------------------------------------------
const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function encodePng(size, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0; // filter: none
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

// --- Shield shape (unit square, y grows downward) ---------------------------
// Half-width at height y: straight sides at the top, curving to a point.
function halfWidth(y, scale) {
  const top = 0.5 - 0.44 * scale;
  const bottom = 0.5 + 0.44 * scale;
  if (y < top || y > bottom) return -1;
  const mid = 0.5 - 0.02 * scale;
  if (y <= mid) return 0.4 * scale;
  const t = (y - mid) / (bottom - mid);
  return 0.4 * scale * Math.pow(1 - t * t, 0.75);
}
const inside = (x, y, scale) => Math.abs(x - 0.5) <= halfWidth(y, scale);

const OUTER = [31, 95, 191]; // blue
const INNER = [226, 236, 252]; // pale blue
const CORE = [31, 95, 191];

function render(size) {
  const px = Buffer.alloc(size * size * 4);
  const SS = 4; // supersampling for smooth edges
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < SS; sy++) {
        for (let sx = 0; sx < SS; sx++) {
          const u = (x + (sx + 0.5) / SS) / size;
          const v = (y + (sy + 0.5) / SS) / size;
          let c = null;
          if (inside(u, v, 1)) c = OUTER;
          if (inside(u, v, 0.8)) c = INNER;
          if (inside(u, v, 0.5)) c = CORE; // plain solid centre, no tick mark
          if (c) {
            r += c[0]; g += c[1]; b += c[2]; a += 255;
          }
        }
      }
      const n = SS * SS;
      const i = (y * size + x) * 4;
      const cov = a / 255;
      px[i] = cov ? Math.round(r / cov) : 0;
      px[i + 1] = cov ? Math.round(g / cov) : 0;
      px[i + 2] = cov ? Math.round(b / cov) : 0;
      px[i + 3] = Math.round(a / n);
    }
  }
  return px;
}

mkdirSync(outDir, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  writeFileSync(join(outDir, `icon${size}.png`), encodePng(size, render(size)));
  console.log(`wrote icons/icon${size}.png`);
}
