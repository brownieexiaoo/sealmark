import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';

const ZIP_VERSION = 20;
const UTF8 = 1 << 11;
const DEFLATE = 8;
const DOS_DATE = 0x0021; // 1980-01-01, independent of filesystem timestamps and time zones.
const ZIP32_LIMIT = 0xffffffff;

const crcTable = Uint32Array.from({ length: 256 }, (_, byte) => {
  let crc = byte;
  for (let bit = 0; bit < 8; bit++) {
    crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return crc;
});

function crc32(data) {
  let crc = 0xffffffff;
  for (const byte of data) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 0xff];
  return (crc ^ 0xffffffff) >>> 0;
}

async function collectFiles(dir, files, prefix = '') {
  const entries = await readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  for (const entry of entries) {
    const path = join(dir, entry.name);
    const name = prefix + entry.name;
    if (entry.name.includes('\\')) throw new Error(`Invalid ZIP path: ${name}`);
    if (entry.isDirectory()) await collectFiles(path, files, `${name}/`);
    else if (entry.isFile()) files.push({ path, name });
    else throw new Error(`Unsupported archive entry: ${path}`);
  }
}

function writeEntryFields(header, start, checksum, compressedSize, size, nameLength) {
  header.writeUInt16LE(ZIP_VERSION, start);
  header.writeUInt16LE(UTF8, start + 2);
  header.writeUInt16LE(DEFLATE, start + 4);
  header.writeUInt16LE(DOS_DATE, start + 8);
  header.writeUInt32LE(checksum, start + 10);
  header.writeUInt32LE(compressedSize, start + 14);
  header.writeUInt32LE(size, start + 18);
  header.writeUInt16LE(nameLength, start + 22);
}

async function writeArchive(dir, output) {
  const files = [];
  await collectFiles(dir, files);
  if (!files.some(({ name }) => name === 'manifest.json')) throw new Error(`No manifest.json in ${dir}`);
  if (files.length >= 0xffff) throw new Error('Too many files for a ZIP32 archive');

  const localRecords = [];
  const centralRecords = [];
  let offset = 0;
  let centralSize = 0;
  for (const file of files) {
    const name = Buffer.from(file.name, 'utf8');
    if (name.length > 0xffff) throw new Error(`ZIP entry name is too long: ${file.name}`);
    const data = await readFile(file.path);
    const compressed = deflateRawSync(data);
    const nextOffset = offset + 30 + name.length + compressed.length;
    if (data.length >= ZIP32_LIMIT || nextOffset >= ZIP32_LIMIT) {
      throw new Error(`ZIP32 size limit exceeded by ${file.name}`);
    }
    const checksum = crc32(data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    writeEntryFields(localHeader, 4, checksum, compressed.length, data.length, name.length);
    localRecords.push(localHeader, name, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(ZIP_VERSION, 4);
    writeEntryFields(centralHeader, 6, checksum, compressed.length, data.length, name.length);
    centralHeader.writeUInt32LE(offset, 42);
    centralRecords.push(centralHeader, name);

    offset = nextOffset;
    centralSize += centralHeader.length + name.length;
  }

  if (offset + centralSize + 22 >= ZIP32_LIMIT) throw new Error('ZIP32 archive size limit exceeded');
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);

  await writeFile(output, [...localRecords, ...centralRecords, eocd]);
}

const root = fileURLToPath(new URL('../', import.meta.url));
const [target, ...extraArgs] = process.argv.slice(2);
if (extraArgs.length > 0 || (target !== undefined && target !== 'chrome' && target !== 'firefox')) {
  console.error('Usage: node scripts/pack.mjs [chrome|firefox]');
  process.exitCode = 1;
} else {
  const { version } = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  for (const browser of target === undefined ? ['chrome', 'firefox'] : [target]) {
    const extension = browser === 'chrome' ? 'zip' : 'xpi';
    const filename = `sealmark-${browser}-v${version}.${extension}`;
    await writeArchive(join(root, 'dist', browser), join(root, 'dist', filename));
    console.log(`dist/${filename}`);
  }
}
