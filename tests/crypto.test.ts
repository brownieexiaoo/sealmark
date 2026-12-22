import { webcrypto } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  createVaultMeta,
  decryptPrivateKey,
  DEFAULT_KDF_ITERATIONS,
  InvalidBackupError,
  InvalidPasswordError,
  rewrapPrivateKey,
  sealPayload,
  unsealEntry,
  validateBackupObject,
} from '../src/core/crypto';
import { normalizeTags, type BookmarkPayload, type VaultBackupFile, type VaultMeta } from '../src/core/types';

const PASSWORD = 'fixture password';
const NEW_PASSWORD = 'updated fixture password';
const WRONG_PASSWORD = 'incorrect fixture password';
const TEST_KDF_ITERATIONS = 10_000;
const ID = 'private-bookmark-fixture';
const PAYLOAD: BookmarkPayload = {
  url: 'https://example.test/private/%E9%9B%AA?q=secret#fragment',
  title: 'Private title: 雪',
  note: 'First private line\nSecond private line: 🔒',
  savedAt: 1_765_432_109_876,
};

let vault: { meta: VaultMeta; privateKey: CryptoKey };

beforeAll(async () => {
  vi.stubGlobal('crypto', webcrypto);
  vault = await createVaultMeta(PASSWORD, TEST_KDF_ITERATIONS);
});

afterAll(() => {
  vi.unstubAllGlobals();
});

it('defaults to 600,000 PBKDF2 iterations', () => {
  expect(DEFAULT_KDF_ITERATIONS).toBe(600_000);
});

it('normalizes tag separators, hashes, whitespace, and case-insensitive duplicates', () => {
  expect(normalizeTags(' \t#Work work, , #Reading，#阅读 \n READING，阅读, # ')).toStrictEqual([
    'Work',
    'Reading',
    '阅读',
  ]);
});

it('unseals a legacy payload with no tags property using the private key', async () => {
  const { meta, privateKey } = vault;
  expect(meta).toMatchObject({ kdf: 'PBKDF2-SHA256', kdfIterations: TEST_KDF_ITERATIONS });
  expect(privateKey.algorithm).toMatchObject({
    name: 'RSA-OAEP',
    modulusLength: 2048,
    hash: { name: 'SHA-256' },
  });

  const entry = await sealPayload(meta.publicKeySpki, PAYLOAD, ID);

  await expect(unsealEntry(privateKey, entry)).resolves.toStrictEqual({ ...PAYLOAD, id: ID });
});

it('round-trips tags without leaking bookmark fields in the entry, ciphertext, or wrapped key', async () => {
  const tags = ['隐私', '阅读'];
  const payload = { ...PAYLOAD, note: 'Plaintext leak sentinel: private note', tags };
  const entry = await sealPayload(vault.meta.publicKeySpki, payload, ID);
  await expect(unsealEntry(vault.privateKey, entry)).resolves.toStrictEqual({ ...payload, id: ID });

  const representations = [
    JSON.stringify(entry),
    Buffer.from(entry.ciphertext, 'base64').toString('utf8'),
    Buffer.from(entry.wrappedKey, 'base64').toString('utf8'),
  ];

  for (const representation of representations) {
    for (const secret of [payload.url, payload.title, payload.note, String(payload.savedAt), ...tags]) {
      expect(representation).not.toContain(secret);
    }
  }
});

it('produces a different IV, wrapped key and ciphertext for the same payload and ID', async () => {
  const { meta, privateKey } = vault;
  const first = await sealPayload(meta.publicKeySpki, PAYLOAD, ID);
  const second = await sealPayload(meta.publicKeySpki, PAYLOAD, ID);

  expect(second.iv).not.toBe(first.iv);
  expect(second.wrappedKey).not.toBe(first.wrappedKey);
  expect(second.ciphertext).not.toBe(first.ciphertext);
  for (const entry of [first, second]) {
    await expect(unsealEntry(privateKey, entry)).resolves.toStrictEqual({ ...PAYLOAD, id: ID });
  }
});

it('rejects unlocking and rewrapping with the wrong current password', async () => {
  await expect(decryptPrivateKey(vault.meta, WRONG_PASSWORD)).rejects.toBeInstanceOf(InvalidPasswordError);
  await expect(rewrapPrivateKey(vault.meta, WRONG_PASSWORD, NEW_PASSWORD)).rejects.toBeInstanceOf(
    InvalidPasswordError,
  );
});

it('unlocks with the new password and reads the original entry without re-sealing it', async () => {
  const entry = Object.freeze(await sealPayload(vault.meta.publicKeySpki, PAYLOAD, ID));
  const { meta } = await rewrapPrivateKey(vault.meta, PASSWORD, NEW_PASSWORD, TEST_KDF_ITERATIONS);

  expect(meta.publicKeySpki).toBe(vault.meta.publicKeySpki);
  await expect(decryptPrivateKey(meta, PASSWORD)).rejects.toBeInstanceOf(InvalidPasswordError);
  const { privateKey } = await decryptPrivateKey(meta, NEW_PASSWORD);
  await expect(unsealEntry(privateKey, entry)).resolves.toStrictEqual({ ...PAYLOAD, id: ID });
});

const malformedBackups: [string, (backup: VaultBackupFile) => unknown][] = [
  ['null', () => null],
  ['array instead of an object', () => []],
  ['unknown format', (backup) => ({ ...backup, format: 'other-vault' })],
  ['unsupported version', (backup) => ({ ...backup, version: 2 })],
  ['invalid export timestamp', (backup) => ({ ...backup, exportedAt: -1 })],
  ['non-array entries', (backup) => ({ ...backup, entries: {} })],
  ['missing metadata', (backup) => ({ ...backup, meta: undefined })],
  ['unknown KDF', (backup) => ({ ...backup, meta: { ...backup.meta, kdf: 'unknown' } })],
  ['zero KDF iterations', (backup) => ({ ...backup, meta: { ...backup.meta, kdfIterations: 0 } })],
  ['excessive KDF iterations', (backup) => ({ ...backup, meta: { ...backup.meta, kdfIterations: 5_000_001 } })],
  ['duplicate entry IDs', (backup) => ({ ...backup, entries: [backup.entries[0], backup.entries[0]] })],
  ['non-base64 salt', (backup) => ({ ...backup, meta: { ...backup.meta, kdfSalt: 'not base64' } })],
  ['incorrect wrapped key size', (backup) => ({
    ...backup,
    entries: [{ ...backup.entries[0], wrappedKey: 'AAAA' }],
  })],
  ['malformed entry after a valid entry', (backup) => ({
    ...backup,
    entries: [...backup.entries, { ...backup.entries[0], id: ' ' }],
  })],
  ['unexpected plaintext entry field', (backup) => ({
    ...backup,
    entries: [{ ...backup.entries[0], url: PAYLOAD.url }],
  })],
];

describe('validateBackupObject', () => {
  let backup: VaultBackupFile;

  beforeAll(async () => {
    backup = {
      format: 'sealmark-vault',
      version: 1,
      exportedAt: PAYLOAD.savedAt + 1,
      meta: vault.meta,
      entries: [await sealPayload(vault.meta.publicKeySpki, PAYLOAD, ID)],
    };
  });

  it('accepts a valid serialized backup', () => {
    expect(validateBackupObject(JSON.parse(JSON.stringify(backup)))).toStrictEqual(backup);
  });

  it.each(malformedBackups)('rejects %s', (_description, makeMalformed) => {
    expect(() => validateBackupObject(makeMalformed(backup))).toThrow(InvalidBackupError);
  });
});
