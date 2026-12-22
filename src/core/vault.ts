import {
  createVaultMeta,
  decryptPrivateKey,
  exportPrivateKeyPkcs8,
  importPrivateKeyPkcs8,
  importPublicKeySpki,
  InvalidBackupError,
  rewrapPrivateKey,
  sealPayload,
  unsealEntry,
  validateBackupObject,
  VaultNotInitializedError,
} from './crypto';
import { autoLockToMs, DEFAULT_SETTINGS, normalizeTags, STORAGE_KEYS } from './types';
import type {
  AutoLockMode,
  BookmarkPayload,
  DecryptedBookmark,
  EncryptedEntry,
  StorageAreaLike,
  UnlockSession,
  VaultBackupFile,
  VaultMeta,
  VaultSettings,
  VaultStatus,
} from './types';

const { META, ENTRIES, SETTINGS, SESSION } = STORAGE_KEYS;

type VaultStorage = {
  [META]?: VaultMeta;
  [ENTRIES]?: EncryptedEntry[];
  [SETTINGS]?: Partial<VaultSettings>;
};

function normalizeSettings(stored?: Partial<VaultSettings>): VaultSettings {
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    changesSinceExport: typeof stored?.changesSinceExport === 'number' ? stored.changesSinceExport : 0,
  };
}

function assertPasswordLength(password: string): void {
  if (password.length < 4) throw new Error('Password must be at least 4 characters.');
}

function assertPrivateKey(privateKey: CryptoKey): void {
  if (!(privateKey instanceof CryptoKey) || privateKey.type !== 'private'
    || privateKey.algorithm.name !== 'RSA-OAEP' || !privateKey.usages.includes('decrypt')) {
    throw new Error('An unlocked vault private key is required.');
  }
}

export class VaultService {
  private pendingMutation: Promise<void> = Promise.resolve();

  constructor(
    private local: StorageAreaLike,
    private session?: StorageAreaLike | null,
    private options?: { kdfIterations?: number },
  ) {}

  async isInitialized(): Promise<boolean> {
    return (await this.getMeta()) !== null;
  }

  async getMeta(): Promise<VaultMeta | null> {
    return (await this.local.get<VaultStorage>(META))[META] ?? null;
  }

  async getSettings(): Promise<VaultSettings> {
    const state = await this.local.get<VaultStorage>(SETTINGS);
    return normalizeSettings(state[SETTINGS]);
  }

  async getStatus(): Promise<VaultStatus> {
    const state = await this.local.get<VaultStorage>([META, ENTRIES, SETTINGS]);
    const meta = state[META] ?? null;
    const initialized = meta != null;
    const settings = normalizeSettings(state[SETTINGS]);
    const unlocked = initialized && settings.autoLock !== 'on-close'
      && (await this.activeSession(meta.publicKeySpki)) !== null;
    return { initialized, unlocked, entryCount: state[ENTRIES]?.length ?? 0, settings };
  }

  initialize(password: string): Promise<CryptoKey> {
    return this.mutate(async () => {
      assertPasswordLength(password);
      if (await this.isInitialized()) throw new Error('Vault is already initialized.');
      const { meta, privateKey, privateKeyPkcs8 } = await createVaultMeta(password, this.options?.kdfIterations);
      await this.local.set({ [META]: meta, [ENTRIES]: [], [SETTINGS]: { ...DEFAULT_SETTINGS } });
      await this.saveSession(privateKeyPkcs8, meta.publicKeySpki, DEFAULT_SETTINGS.autoLock);
      return privateKey;
    });
  }

  sealBookmark(input: { url: string; title: string; note?: string; tags?: string[] }): Promise<EncryptedEntry> {
    return this.mutate(async () => {
      const meta = await this.requireMeta();
      const url = input.url.trim();
      if (url.length === 0) throw new Error('Bookmark URL is required.');
      const title = input.title.trim();
      const note = input.note?.trim();
      const tags = normalizeTags(input.tags);
      const entry = await sealPayload(meta.publicKeySpki, {
        url,
        title,
        ...(note ? { note } : {}),
        ...(tags.length > 0 ? { tags } : {}),
        savedAt: Date.now(),
      });
      const entries = await this.getEntries();
      await this.setChangedEntries([entry, ...entries]);
      return entry;
    });
  }

  unlock(password: string): Promise<CryptoKey> {
    return this.mutate(async () => {
      const meta = await this.requireMeta();
      const { privateKey, privateKeyPkcs8 } = await decryptPrivateKey(meta, password);
      await this.saveSession(privateKeyPkcs8, meta.publicKeySpki, (await this.getSettings()).autoLock);
      return privateKey;
    });
  }

  restoreSession(): Promise<CryptoKey | null> {
    return this.mutate(async () => {
      if (!this.session) return null;
      const [meta, { autoLock }] = await Promise.all([this.getMeta(), this.getSettings()]);
      if (!meta || autoLock === 'on-close') return null;
      const session = await this.activeSession(meta.publicKeySpki, true);
      if (!session) return null;

      let privateKey: CryptoKey;
      try {
        privateKey = await importPrivateKeyPkcs8(session.privateKeyPkcs8);
      } catch (error) {
        if (!(error instanceof DOMException) || (error.name !== 'DataError' && error.name !== 'InvalidCharacterError')) throw error;
        await this.clearSession();
        return null;
      }
      await this.saveSession(session.privateKeyPkcs8, meta.publicKeySpki, autoLock);
      return privateKey;
    });
  }

  async getSessionExpiresAt(): Promise<number | null> {
    if (!this.session) return null;
    const state = await this.local.get<VaultStorage>([META, SETTINGS]);
    const meta = state[META];
    if (!meta || normalizeSettings(state[SETTINGS]).autoLock === 'on-close') return null;
    return (await this.activeSession(meta.publicKeySpki))?.expiresAt ?? null;
  }

  touchSession(): Promise<number | null> {
    return this.mutate(async () => {
      if (!this.session) return null;
      const [meta, { autoLock }] = await Promise.all([this.getMeta(), this.getSettings()]);
      if (!meta || autoLock === 'on-close') return null;
      const session = await this.activeSession(meta.publicKeySpki, true);
      return session ? this.saveSession(session.privateKeyPkcs8, meta.publicKeySpki, autoLock) : null;
    });
  }

  lock(): Promise<void> {
    return this.mutate(() => this.clearSession());
  }

  lockIfExpired(): Promise<number | null> {
    return this.mutate(async () => {
      if (!this.session) return null;
      const { [SESSION]: session } = await this.session.get<{ [SESSION]?: UnlockSession }>(SESSION);
      if (!session) return null;
      const remaining = Number.isSafeInteger(session.expiresAt) ? session.expiresAt - Date.now() : 0;
      if (remaining > 0) return remaining;
      await this.clearSession();
      return null;
    });
  }

  async listBookmarks(privateKey: CryptoKey): Promise<{ items: DecryptedBookmark[]; failedCount: number }> {
    const entries = await this.getEntries();
    const results = await Promise.allSettled(entries.map((entry) => unsealEntry(privateKey, entry)));
    const items: DecryptedBookmark[] = [];
    for (const result of results) {
      if (result.status === 'fulfilled') items.push(result.value);
    }
    items.sort((a, b) => b.savedAt - a.savedAt);
    return { items, failedCount: entries.length - items.length };
  }

  updateBookmark(
    id: string,
    patch: { title?: string; note?: string; tags?: string[] },
    privateKey: CryptoKey,
  ): Promise<DecryptedBookmark> {
    return this.mutate(async () => {
      assertPrivateKey(privateKey);
      const meta = await this.requireMeta();
      const entries = await this.getEntries();
      const index = entries.findIndex((entry) => entry.id === id);
      if (index === -1) throw new Error('Bookmark not found.');

      const bookmark = await unsealEntry(privateKey, entries[index]);
      const title = patch.title === undefined ? bookmark.title : patch.title.trim();
      const note = patch.note === undefined ? bookmark.note : patch.note.trim() || undefined;
      const tags = patch.tags === undefined ? bookmark.tags : normalizeTags(patch.tags);
      const updatedPayload: BookmarkPayload = {
        url: bookmark.url,
        title,
        ...(note !== undefined ? { note } : {}),
        ...(tags?.length ? { tags } : {}),
        savedAt: bookmark.savedAt,
      };
      entries[index] = await sealPayload(meta.publicKeySpki, updatedPayload, id);
      await this.setChangedEntries(entries);
      return { ...updatedPayload, id };
    });
  }

  deleteBookmark(id: string, privateKey: CryptoKey): Promise<void> {
    return this.mutate(async () => {
      assertPrivateKey(privateKey);
      const entries = await this.getEntries();
      const index = entries.findIndex((entry) => entry.id === id);
      if (index === -1) return;
      entries.splice(index, 1);
      await this.setChangedEntries(entries);
    });
  }

  updateSettings(patch: Partial<VaultSettings>, privateKey?: CryptoKey): Promise<VaultSettings> {
    return this.mutate(async () => {
      const previous = await this.getSettings();
      const settings = { ...previous, ...patch };
      await this.local.set({ [SETTINGS]: settings });
      if (settings.autoLock === previous.autoLock) return settings;
      if (settings.autoLock === 'on-close') {
        await this.clearSession();
      } else if (this.session) {
        const meta = await this.getMeta();
        if (meta && previous.autoLock === 'on-close' && privateKey?.extractable) {
          assertPrivateKey(privateKey);
          await this.saveSession(await exportPrivateKeyPkcs8(privateKey), meta.publicKeySpki, settings.autoLock);
        } else if (meta) {
          const session = await this.activeSession(meta.publicKeySpki, true);
          if (session) await this.saveSession(session.privateKeyPkcs8, meta.publicKeySpki, settings.autoLock);
        }
      }
      return settings;
    });
  }

  changePassword(currentPassword: string, newPassword: string): Promise<CryptoKey> {
    return this.mutate(async () => {
      assertPasswordLength(newPassword);
      const currentMeta = await this.requireMeta();
      const { meta, privateKey, privateKeyPkcs8 } = await rewrapPrivateKey(
        currentMeta, currentPassword, newPassword, this.options?.kdfIterations,
      );
      await this.local.set({ [META]: meta });
      await this.saveSession(privateKeyPkcs8, meta.publicKeySpki, (await this.getSettings()).autoLock);
      return privateKey;
    });
  }

  exportBackup(privateKey: CryptoKey): Promise<VaultBackupFile> {
    return this.mutate(async () => {
      assertPrivateKey(privateKey);
      const state = await this.local.get<VaultStorage>([META, ENTRIES, SETTINGS]);
      const meta = state[META];
      if (!meta) throw new VaultNotInitializedError();
      const exportedAt = Date.now();
      const settings = normalizeSettings(state[SETTINGS]);
      await this.local.set({ [SETTINGS]: { ...settings, lastExportedAt: exportedAt, changesSinceExport: 0 } });
      return { format: 'sealmark-vault', version: 1, exportedAt, meta, entries: state[ENTRIES] ?? [] };
    });
  }

  async inspectBackup(rawJson: string): Promise<{ backup: VaultBackupFile; sameKey: boolean; entryCount: number }> {
    let data: unknown;
    try {
      data = JSON.parse(rawJson);
    } catch {
      throw new InvalidBackupError();
    }
    const backup = validateBackupObject(data);
    const meta = await this.getMeta();
    return { backup, sameKey: meta?.publicKeySpki === backup.meta.publicKeySpki, entryCount: backup.entries.length };
  }

  importBackup(
    backup: VaultBackupFile,
    options: {
      mode: 'replace' | 'merge';
      currentPrivateKey?: CryptoKey;
      backupPassword?: string;
      unlockAfter?: boolean;
      requireUninitialized?: boolean;
    },
  ): Promise<{ added: number; total: number; locked: boolean; privateKey?: CryptoKey }> {
    return this.mutate(async () => {
      if (options.requireUninitialized && await this.getMeta()) throw new Error('Vault is already initialized.');
      const validated = validateBackupObject(backup);
      if (options.mode === 'replace') {
        if (!options.backupPassword) throw new Error('Backup password is required to verify replacement backup.');
        await importPublicKeySpki(validated.meta.publicKeySpki);
        const { privateKey, privateKeyPkcs8 } = await decryptPrivateKey(validated.meta, options.backupPassword);
        // Verify public/private keypair matches and all entries decrypt before overwriting current vault.
        const probe = await sealPayload(validated.meta.publicKeySpki, { url: 'https://verify.invalid', title: 'verify', savedAt: 0 });
        try {
          await unsealEntry(privateKey, probe);
          await Promise.all(validated.entries.map((entry) => unsealEntry(privateKey, entry)));
        } catch {
          throw new InvalidBackupError('Backup keys or entries failed integrity verification.');
        }
        const settings = await this.getSettings();
        await this.clearSession();
        await this.local.set({
          [META]: validated.meta,
          [ENTRIES]: validated.entries,
          [SETTINGS]: { ...settings, changesSinceExport: 0 },
        });
        const total = validated.entries.length;
        if (options.unlockAfter) {
          await this.saveSession(privateKeyPkcs8, validated.meta.publicKeySpki, settings.autoLock);
          return { added: total, total, locked: false, privateKey };
        }
        return { added: total, total, locked: true };
      }

      const meta = await this.requireMeta();
      if (options.currentPrivateKey !== undefined) assertPrivateKey(options.currentPrivateKey);
      const entries = await this.getEntries();
      const ids = new Set(entries.map((entry) => entry.id));
      let added = validated.entries.filter((entry) => {
        if (ids.has(entry.id)) return false;
        ids.add(entry.id);
        return true;
      });
      if (validated.meta.publicKeySpki !== meta.publicKeySpki) {
        if (!options.backupPassword) throw new Error('Backup password is required to merge a different vault.');
        const { privateKey } = await decryptPrivateKey(validated.meta, options.backupPassword);
        added = await Promise.all(added.map(async (entry) => {
          const { id, ...payload } = await unsealEntry(privateKey, entry);
          return sealPayload(meta.publicKeySpki, payload, id);
        }));
      }
      if (added.length > 0) await this.setChangedEntries(entries.concat(added));
      return { added: added.length, total: entries.length + added.length, locked: false };
    });
  }

  wipeVault(): Promise<void> {
    return this.mutate(async () => {
      await this.local.remove([META, ENTRIES, SETTINGS]);
      await this.clearSession();
    });
  }

  private mutate<T>(operation: () => Promise<T>): Promise<T> {
    // The popup and background share an origin and can both modify the vault.
    const locks = globalThis.navigator?.locks;
    if (locks) return locks.request('sealmark-vault', operation);

    const result = this.pendingMutation.then(operation);
    this.pendingMutation = result.then(() => undefined, () => undefined);
    return result;
  }

  private async requireMeta(): Promise<VaultMeta> {
    const meta = await this.getMeta();
    if (!meta) throw new VaultNotInitializedError();
    return meta;
  }

  private async getEntries(): Promise<EncryptedEntry[]> {
    return (await this.local.get<VaultStorage>(ENTRIES))[ENTRIES] ?? [];
  }

  private async setChangedEntries(entries: EncryptedEntry[]): Promise<void> {
    const settings = await this.getSettings();
    settings.changesSinceExport += 1;
    await this.local.set({ [ENTRIES]: entries, [SETTINGS]: settings });
  }

  private async activeSession(expectedPublicKeySpki: string, removeInvalid = false): Promise<UnlockSession | null> {
    if (!this.session) return null;
    const { [SESSION]: session } = await this.session.get<{ [SESSION]?: UnlockSession }>(SESSION);
    if (!session) return null;
    if (typeof session.privateKeyPkcs8 === 'string' && session.privateKeyPkcs8.length > 0
      && session.publicKeySpki === expectedPublicKeySpki
      && Number.isSafeInteger(session.expiresAt) && session.expiresAt > Date.now()) {
      return session;
    }
    if (removeInvalid) await this.clearSession();
    return null;
  }

  private async saveSession(
    privateKeyPkcs8: string,
    publicKeySpki: string,
    mode: AutoLockMode,
  ): Promise<number | null> {
    const timeout = autoLockToMs(mode);
    if (!this.session || timeout === null) return null;
    const expiresAt = Date.now() + timeout;
    await this.session.set({ [SESSION]: { privateKeyPkcs8, publicKeySpki, expiresAt } });
    return expiresAt;
  }

  private async clearSession(): Promise<void> {
    await this.session?.remove(SESSION);
  }
}
