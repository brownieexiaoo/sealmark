export type AutoLockMode = 'on-close' | '1m' | '5m' | '15m' | '30m';
export type OpenMode = 'window' | 'popup';

export interface VaultSettings {
  autoLock: AutoLockMode;
  openMode: OpenMode;
  lastExportedAt?: number;
  changesSinceExport: number;
}

export const DEFAULT_SETTINGS: VaultSettings = { autoLock: '5m', openMode: 'window', changesSinceExport: 0 };

export interface CapturedTab {
  tabId?: number;
  url: string;
  title: string;
  incognito?: boolean;
}

export interface VaultMeta {
  version: 1;
  kdf: 'PBKDF2-SHA256';
  kdfIterations: number;
  kdfSalt: string;
  publicKeySpki: string;
  encryptedPrivateKey: string;
  privateKeyIv: string;
  createdAt: number;
  updatedAt: number;
}

export interface EncryptedEntry {
  id: string;
  v: 1;
  wrappedKey: string;
  iv: string;
  ciphertext: string;
}

export interface BookmarkPayload {
  url: string;
  title: string;
  note?: string;
  tags?: string[];
  savedAt: number;
}

export function normalizeTags(input?: string | readonly string[]): string[] {
  const tags: string[] = [];
  if (input === undefined) return tags;

  const seen = new Set<string>();
  for (const raw of typeof input === 'string' ? input.split(/[,，\s]+/) : input) {
    const tag = raw.replace(/^[#\s]+/, '').slice(0, 32).trimEnd();
    if (!tag) continue;

    const key = tag.toLowerCase();
    if (seen.has(key)) continue;

    seen.add(key);
    tags.push(tag);
    if (tags.length === 20) break;
  }
  return tags;
}

export interface DecryptedBookmark extends BookmarkPayload {
  id: string;
}

export interface VaultBackupFile {
  format: 'sealmark-vault';
  version: 1;
  exportedAt: number;
  meta: VaultMeta;
  entries: EncryptedEntry[];
}

export interface UnlockSession {
  privateKeyPkcs8: string;
  publicKeySpki: string;
  expiresAt: number;
}

export interface StorageAreaLike {
  get<T = Record<string, unknown>>(keys: string | string[]): Promise<T>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export const STORAGE_KEYS = {
  META: 'sealmark_meta',
  ENTRIES: 'sealmark_entries',
  SETTINGS: 'sealmark_settings',
  SESSION: 'sealmark_session',
  PENDING_TAB: 'sealmark_pending_tab',
  WINDOW_ID: 'sealmark_window_id',
} as const;

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  entryCount: number;
  settings: VaultSettings;
}

export function autoLockToMs(mode: AutoLockMode): number | null {
  switch (mode) {
    case 'on-close': return null;
    case '1m': return 60_000;
    case '5m': return 300_000;
    case '15m': return 900_000;
    case '30m': return 1_800_000;
  }
}
