import { normalizeTags } from './types';
import type { BookmarkPayload, DecryptedBookmark, EncryptedEntry, VaultBackupFile, VaultMeta } from './types';

export class InvalidPasswordError extends Error {
  override name = 'InvalidPasswordError';

  constructor(message = 'Invalid password.') {
    super(message);
  }
}

export class VaultNotInitializedError extends Error {
  override name = 'VaultNotInitializedError';

  constructor(message = 'Vault is not initialized.') {
    super(message);
  }
}

export class InvalidBackupError extends Error {
  override name = 'InvalidBackupError';

  constructor(message = 'Invalid Sealmark backup.') {
    super(message);
  }
}

export const DEFAULT_KDF_ITERATIONS = 600_000;
export const MAX_KDF_ITERATIONS = 5_000_000;

const RSA_OAEP = { name: 'RSA-OAEP', hash: 'SHA-256' };
const AES_GCM = { name: 'AES-GCM', length: 256 };
const SALT_BYTES = 16;
const IV_BYTES = 12;
const RSA_BITS = 2048;
const GCM_TAG_BYTES = 16;
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function toBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x2000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function fromBase64(value: string) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function validIterations(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= MAX_KDF_ITERATIONS;
}

async function deriveKek(password: string, salt: BufferSource, iterations: number) {
  const { subtle } = globalThis.crypto;
  const material = await subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    AES_GCM,
    false,
    ['encrypt', 'decrypt'],
  );
}

async function encryptPkcs8(pkcs8: ArrayBuffer, password: string, iterations: number) {
  const crypto = globalThis.crypto;
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const kek = await deriveKek(password, salt, iterations);
  const ciphertext = await crypto.subtle.encrypt({ name: AES_GCM.name, iv }, kek, pkcs8);
  return {
    kdf: 'PBKDF2-SHA256' as const,
    kdfIterations: iterations,
    kdfSalt: toBase64(salt.buffer),
    encryptedPrivateKey: toBase64(ciphertext),
    privateKeyIv: toBase64(iv.buffer),
  };
}

async function decryptPkcs8(meta: VaultMeta, password: string): Promise<ArrayBuffer> {
  const kek = await deriveKek(password, fromBase64(meta.kdfSalt), meta.kdfIterations);
  const iv = fromBase64(meta.privateKeyIv);
  const ciphertext = fromBase64(meta.encryptedPrivateKey);
  try {
    return await globalThis.crypto.subtle.decrypt({ name: AES_GCM.name, iv }, kek, ciphertext);
  } catch (error) {
    if (error instanceof DOMException && error.name === 'OperationError') {
      throw new InvalidPasswordError();
    }
    throw error;
  }
}

function importPrivateKey(pkcs8: BufferSource): Promise<CryptoKey> {
  // Timed unlock can be enabled from on-close mode without asking for the password again.
  return globalThis.crypto.subtle.importKey('pkcs8', pkcs8, RSA_OAEP, true, ['decrypt']);
}

export async function createVaultMeta(
  password: string,
  iterations = DEFAULT_KDF_ITERATIONS,
): Promise<{ meta: VaultMeta; privateKey: CryptoKey; privateKeyPkcs8: string }> {
  if (!validIterations(iterations)) throw new RangeError('Invalid PBKDF2 iteration count.');

  const { subtle } = globalThis.crypto;
  const { publicKey, privateKey } = await subtle.generateKey(
    { ...RSA_OAEP, modulusLength: RSA_BITS, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ['encrypt', 'decrypt'],
  );
  const [spki, pkcs8] = await Promise.all([subtle.exportKey('spki', publicKey), subtle.exportKey('pkcs8', privateKey)]);
  const encryptedKey = await encryptPkcs8(pkcs8, password, iterations);
  const now = Date.now();
  const meta: VaultMeta = {
    version: 1,
    ...encryptedKey,
    publicKeySpki: toBase64(spki),
    createdAt: now,
    updatedAt: now,
  };
  return { meta, privateKey, privateKeyPkcs8: toBase64(pkcs8) };
}

export async function decryptPrivateKey(
  meta: VaultMeta,
  password: string,
): Promise<{ privateKey: CryptoKey; privateKeyPkcs8: string }> {
  const pkcs8 = await decryptPkcs8(meta, password);
  return { privateKey: await importPrivateKey(pkcs8), privateKeyPkcs8: toBase64(pkcs8) };
}

export async function importPrivateKeyPkcs8(pkcs8Base64: string): Promise<CryptoKey> {
  return importPrivateKey(fromBase64(pkcs8Base64));
}

export async function exportPrivateKeyPkcs8(privateKey: CryptoKey): Promise<string> {
  return toBase64(await globalThis.crypto.subtle.exportKey('pkcs8', privateKey));
}

export async function importPublicKeySpki(spkiBase64: string): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey('spki', fromBase64(spkiBase64), RSA_OAEP, false, ['encrypt']);
}

export async function rewrapPrivateKey(
  meta: VaultMeta,
  currentPassword: string,
  newPassword: string,
  iterations = meta.kdfIterations,
): Promise<{ meta: VaultMeta; privateKey: CryptoKey; privateKeyPkcs8: string }> {
  if (!validIterations(iterations)) throw new RangeError('Invalid PBKDF2 iteration count.');

  const pkcs8 = await decryptPkcs8(meta, currentPassword);
  const [privateKey, encryptedKey] = await Promise.all([
    importPrivateKey(pkcs8),
    encryptPkcs8(pkcs8, newPassword, iterations),
  ]);
  return {
    meta: { ...meta, ...encryptedKey, updatedAt: Date.now() },
    privateKey,
    privateKeyPkcs8: toBase64(pkcs8),
  };
}

export async function sealPayload(publicKeySpki: string, payload: BookmarkPayload, id?: string): Promise<EncryptedEntry> {
  const crypto = globalThis.crypto;
  const { subtle } = crypto;
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const [publicKey, dek] = await Promise.all([
    importPublicKeySpki(publicKeySpki),
    subtle.generateKey(AES_GCM, true, ['encrypt']),
  ]);
  const [ciphertext, wrappedKey] = await Promise.all([
    subtle.encrypt({ name: AES_GCM.name, iv }, dek, encoder.encode(JSON.stringify(payload))),
    subtle.exportKey('raw', dek).then((rawKey) => subtle.encrypt(RSA_OAEP.name, publicKey, rawKey)),
  ]);
  return {
    id: id ?? crypto.randomUUID(),
    v: 1,
    wrappedKey: toBase64(wrappedKey),
    iv: toBase64(iv.buffer),
    ciphertext: toBase64(ciphertext),
  };
}

export async function unsealEntry(privateKey: CryptoKey, entry: EncryptedEntry): Promise<DecryptedBookmark> {
  if (entry.v !== 1) throw new Error('Unsupported encrypted entry version.');
  const { subtle } = globalThis.crypto;
  const rawKey = await subtle.decrypt(RSA_OAEP.name, privateKey, fromBase64(entry.wrappedKey));
  if (rawKey.byteLength !== AES_GCM.length / 8) throw new Error('Invalid bookmark key length.');
  const dek = await subtle.importKey('raw', rawKey, AES_GCM, false, ['decrypt']);
  const plaintext = await subtle.decrypt(
    { name: AES_GCM.name, iv: fromBase64(entry.iv) },
    dek,
    fromBase64(entry.ciphertext),
  );
  const payload: unknown = JSON.parse(decoder.decode(plaintext));
  if (typeof payload !== 'object' || payload === null
    || !('url' in payload) || typeof payload.url !== 'string'
    || !('title' in payload) || typeof payload.title !== 'string'
    || !('savedAt' in payload) || !isTimestamp(payload.savedAt)) {
    throw new Error('Invalid bookmark payload.');
  }
  const { url, title, savedAt } = payload;
  const bookmark: DecryptedBookmark = { url, title, savedAt, id: entry.id };
  if ('note' in payload) {
    if (typeof payload.note !== 'string') throw new Error('Invalid bookmark note.');
    bookmark.note = payload.note;
  }
  if ('tags' in payload && payload.tags !== undefined) {
    if (!Array.isArray(payload.tags) || !payload.tags.every((tag) => typeof tag === 'string')) {
      throw new Error('Invalid bookmark tags.');
    }
    const tags = normalizeTags(payload.tags);
    if (tags.length > 0) bookmark.tags = tags;
  }
  return bookmark;
}

function hasFields<K extends string>(value: unknown, fields: readonly K[]): value is Record<K, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    && Object.keys(value).length === fields.length
    && fields.every((field) => Object.prototype.hasOwnProperty.call(value, field));
}

function isTimestamp(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function base64Length(value: unknown): number {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) return -1;
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  const dataLength = value.length - padding;
  const invalid = value.search(/[^A-Za-z0-9+/]/);
  if (invalid !== (padding === 0 ? -1 : dataLength)) return -1;
  if (padding !== 0) {
    const last = BASE64_ALPHABET.indexOf(value.charAt(dataLength - 1));
    if ((last & (padding === 2 ? 15 : 3)) !== 0) return -1;
  }
  return value.length / 4 * 3 - padding;
}

const META_FIELDS = [
  'version', 'kdf', 'kdfIterations', 'kdfSalt', 'publicKeySpki',
  'encryptedPrivateKey', 'privateKeyIv', 'createdAt', 'updatedAt',
] as const;
const ENTRY_FIELDS = ['id', 'v', 'wrappedKey', 'iv', 'ciphertext'] as const;
const BACKUP_FIELDS = ['format', 'version', 'exportedAt', 'meta', 'entries'] as const;

function isVaultMeta(value: unknown): value is VaultMeta {
  return hasFields(value, META_FIELDS) && value.version === 1 && value.kdf === 'PBKDF2-SHA256'
    && validIterations(value.kdfIterations) && base64Length(value.kdfSalt) === SALT_BYTES
    && base64Length(value.publicKeySpki) > 0 && base64Length(value.privateKeyIv) === IV_BYTES
    && base64Length(value.encryptedPrivateKey) > GCM_TAG_BYTES
    && isTimestamp(value.createdAt) && isTimestamp(value.updatedAt);
}

function isEncryptedEntry(value: unknown): value is EncryptedEntry {
  return hasFields(value, ENTRY_FIELDS) && value.v === 1
    && typeof value.id === 'string' && value.id.trim().length > 0
    && base64Length(value.wrappedKey) === RSA_BITS / 8 && base64Length(value.iv) === IV_BYTES
    && base64Length(value.ciphertext) > GCM_TAG_BYTES;
}

export function validateBackupObject(data: unknown): VaultBackupFile {
  if (!hasFields(data, BACKUP_FIELDS) || data.format !== 'sealmark-vault' || data.version !== 1
    || !isTimestamp(data.exportedAt) || !isVaultMeta(data.meta) || !Array.isArray(data.entries)) {
    throw new InvalidBackupError();
  }
  const seenIds = new Set<string>();
  for (const entry of data.entries) {
    if (!isEncryptedEntry(entry) || seenIds.has(entry.id)) throw new InvalidBackupError();
    seenIds.add(entry.id);
  }
  return { format: data.format, version: data.version, exportedAt: data.exportedAt, meta: data.meta, entries: data.entries };
}
