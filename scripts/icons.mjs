import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';

const sizes = [16, 32, 48, 128];
const sampleOffsets = [0.25, 0.75];
const slate = [0x1c, 0x1f, 0x26];
const terracotta = [0xc4, 0x4b, 0x34];
const alabaster = [0xf6, 0xf4, 0xef];
const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

const crcTable = Uint32Array.from({ length: 256 }, (_, byte) => {
  let crc = byte;
  for (let bit = 0; bit < 8; bit++) {
    crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return crc;
});

// Shape coordinates mirror the 128 × 128 viewBox in src/assets/icon.svg.
function sample(x, y) {
  const dx = Math.max(29 - x, 0, x - 99);
  const dy = Math.max(29 - y, 0, y - 99);
  if (dx * dx + dy * dy > 25 * 25) return null;

  const centerX = x - 64;
  const circleY = y - 51;
  if (centerX * centerX + circleY * circleY <= 8 * 8 ||
      (y >= 55 && y <= 68 && Math.abs(centerX) <= 3 + (y - 55) * 2 / 13)) {
    return alabaster;
  }

  const topX = Math.max(46 - x, 0, x - 82);
  const topY = Math.max(33 - y, 0);
  if (topX * topX + topY * topY <= 6 * 6 && y <= 89 + Math.abs(centerX) * 14 / 24) {
    return terracotta;
  }
  return slate;
}

function chunk(type, data) {
  const bytes = Buffer.allocUnsafe(data.length + 12);
  bytes.writeUInt32BE(data.length, 0);
  bytes.write(type, 4, 4, 'ascii');
  data.copy(bytes, 8);
  let crc = 0xffffffff;
  for (let i = 4; i < bytes.length - 4; i++) {
    crc = (crc >>> 8) ^ crcTable[(crc ^ bytes[i]) & 0xff];
  }
  bytes.writeUInt32BE((crc ^ 0xffffffff) >>> 0, bytes.length - 4);
  return bytes;
}

function renderIcon(size) {
  const scale = 128 / size;
  const stride = 1 + size * 4;
  const pixels = Buffer.alloc(stride * size); // First byte of each row is PNG filter 0.
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let coverage = 0;
      let red = 0;
      let green = 0;
      let blue = 0;
      for (const sy of sampleOffsets) {
        for (const sx of sampleOffsets) {
          const color = sample((x + sx) * scale, (y + sy) * scale);
          if (color === null) continue;
          coverage++;
          red += color[0];
          green += color[1];
          blue += color[2];
        }
      }
      if (coverage === 0) continue;
      const offset = y * stride + 1 + x * 4;
      pixels[offset] = Math.round(red / coverage);
      pixels[offset + 1] = Math.round(green / coverage);
      pixels[offset + 2] = Math.round(blue / coverage);
      pixels[offset + 3] = Math.round(255 * coverage / 4);
    }
  }

  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8;
  header[9] = 6; // RGBA
  return Buffer.concat([
    signature,
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(pixels)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

export async function generateIcons(outDir) {
  await mkdir(outDir, { recursive: true });
  await Promise.all(sizes.map((size) => writeFile(join(outDir, `icon-${size}.png`), renderIcon(size))));
}
