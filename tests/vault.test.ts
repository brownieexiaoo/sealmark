import { webcrypto } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { InvalidPasswordError, sealPayload, validateBackupObject, VaultNotInitializedError } from '../src/core/crypto';
import { STORAGE_KEYS, type StorageAreaLike, type UnlockSession } from '../src/core/types';
import { VaultService } from '../src/core/vault';

const NOW = 1_765_432_109_876;
const FIVE_MINUTES = 300_000;
const PASSWORD = 'current vault password';
const BACKUP_PASSWORD = 'foreign vault password';
const WRONG_PASSWORD = 'incorrect vault password';
const LOCAL_BOOKMARK = {
  url: 'https://example.test/private/local',
  title: 'Local private bookmark',
};
const FOREIGN_BOOKMARK = {
  url: 'https://example.test/private/foreign',
  title: 'Foreign private bookmark',
  note: 'Confidential import note',
};

class InMemoryStorage implements StorageAreaLike {
  private readonly values = new Map<string, unknown>();

  serialize(): string {
    return JSON.stringify([...this.values]);
  }

  async get<T = Record<string, unknown>>(keys: string | string[]): Promise<T> {
    const result: Record<string, unknown> = {};
    for (const key of typeof keys === 'string' ? [keys] : keys) {
      if (this.values.has(key)) result[key] = structuredClone(this.values.get(key));
    }
    return result as T;
  }

  async set(items: Record<string, unknown>): Promise<void> {
    for (const [key, value] of Object.entries(items)) {
      this.values.set(key, structuredClone(value));
    }
  }

  async remove(keys: string | string[]): Promise<void> {
    for (const key of typeof keys === 'string' ? [keys] : keys) this.values.delete(key);
  }
}

function createVault() {
  const local = new InMemoryStorage();
  const session = new InMemoryStorage();
  const vault = new VaultService(local, session, { kdfIterations: 10_000 });
  return { vault, local, session };
}

async function readSession(storage: StorageAreaLike): Promise<UnlockSession | undefined> {
  const { SESSION } = STORAGE_KEYS;
  return (await storage.get<{ [SESSION]?: UnlockSession }>(SESSION))[SESSION];
}

async function makeForeignBackup() {
  const { vault } = createVault();
  const privateKey = await vault.initialize(BACKUP_PASSWORD);
  const entry = await vault.sealBookmark(FOREIGN_BOOKMARK);
  return { entry, backup: await vault.exportBackup(privateKey) };
}

beforeAll(() => {
  if (!globalThis.crypto) vi.stubGlobal('crypto', webcrypto);
});

afterAll(() => {
  vi.unstubAllGlobals();
});

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW);
});

afterEach(() => {
  vi.useRealTimers();
});

it('accepts writes while locked and lists newest first after unlocking', async () => {
  const { vault } = createVault();
  await expect(vault.getStatus()).resolves.toMatchObject({ initialized: false, unlocked: false, entryCount: 0 });
  await expect(vault.sealBookmark(LOCAL_BOOKMARK)).rejects.toBeInstanceOf(VaultNotInitializedError);

  await vault.initialize(PASSWORD);
  await vault.lock();
  const newer = await vault.sealBookmark(FOREIGN_BOOKMARK);
  await expect(vault.getStatus()).resolves.toMatchObject({ initialized: true, unlocked: false, entryCount: 1 });

  // Simulate a clock adjustment so insertion order cannot stand in for savedAt order.
  vi.setSystemTime(NOW - 1_000);
  const older = await vault.sealBookmark(LOCAL_BOOKMARK);
  await expect(vault.getStatus()).resolves.toMatchObject({ initialized: true, unlocked: false, entryCount: 2 });

  await expect(vault.unlock(WRONG_PASSWORD)).rejects.toBeInstanceOf(InvalidPasswordError);
  await expect(vault.getStatus()).resolves.toMatchObject({ unlocked: false });
  const privateKey = await vault.unlock(PASSWORD);
  await expect(vault.getStatus()).resolves.toMatchObject({ unlocked: true });

  const olderBookmark = { ...LOCAL_BOOKMARK, id: older.id, savedAt: NOW - 1_000 };
  await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
    items: [{ ...FOREIGN_BOOKMARK, id: newer.id, savedAt: NOW }, olderBookmark],
    failedCount: 0,
  });
  await vault.deleteBookmark(newer.id, privateKey);
  await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({ items: [olderBookmark], failedCount: 0 });
});

it('seals tags without a password while locked and lists normalized tags after unlocking', async () => {
  const { vault, local } = createVault();
  await vault.initialize(PASSWORD);
  await vault.lock();

  const entry = await vault.sealBookmark({ ...LOCAL_BOOKMARK, tags: [' #工作 ', '阅读', '工作'] });
  await expect(vault.getStatus()).resolves.toMatchObject({ unlocked: false });
  const stored = local.serialize();
  expect(stored).not.toContain('工作');
  expect(stored).not.toContain('阅读');

  const privateKey = await vault.unlock(PASSWORD);
  await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
    items: [{ ...LOCAL_BOOKMARK, id: entry.id, savedAt: NOW, tags: ['工作', '阅读'] }],
    failedCount: 0,
  });
});

describe('updateBookmark', () => {
  it('persists tag changes and clears tags without changing bookmark identity or saved time', async () => {
    const { vault, local, session } = createVault();
    const privateKey = await vault.initialize(PASSWORD);
    const original = { ...LOCAL_BOOKMARK, note: 'Keep this note' };
    const { id } = await vault.sealBookmark({ ...original, tags: ['旧标签'] });
    const unchanged = { ...original, id, savedAt: NOW };
    const updated = { ...unchanged, tags: ['工作', '阅读'] };
    vi.setSystemTime(NOW + 1_000);

    await expect(vault.updateBookmark(id, { tags: updated.tags }, privateKey)).resolves.toStrictEqual(updated);
    const reopened = new VaultService(local, session);
    await expect(reopened.listBookmarks(privateKey)).resolves.toStrictEqual({ items: [updated], failedCount: 0 });

    const cleared = await vault.updateBookmark(id, { tags: [] }, privateKey);
    expect(cleared).toMatchObject(unchanged);
    expect(cleared.tags ?? []).toStrictEqual([]);
    await expect(reopened.listBookmarks(privateKey)).resolves.toStrictEqual({ items: [cleared], failedCount: 0 });
  });

  it('rejects a missing bookmark ID without changing the stored bookmarks', async () => {
    const { vault } = createVault();
    const privateKey = await vault.initialize(PASSWORD);
    const { id } = await vault.sealBookmark(LOCAL_BOOKMARK);

    await expect(vault.updateBookmark('missing-bookmark', { tags: ['阅读'] }, privateKey)).rejects.toThrow();
    await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
      items: [{ ...LOCAL_BOOKMARK, id, savedAt: NOW }],
      failedCount: 0,
    });
  });
});

describe('open mode settings', () => {
  it('defaults to window mode in settings and status after initialization', async () => {
    const { vault } = createVault();
    await vault.initialize(PASSWORD);

    await expect(vault.getSettings()).resolves.toMatchObject({ openMode: 'window' });
    expect((await vault.getStatus()).settings.openMode).toBe('window');
  });

  it('supplies window mode for legacy settings without changing the saved auto-lock mode', async () => {
    const { vault, local } = createVault();
    await vault.initialize(PASSWORD);
    const legacy = { [STORAGE_KEYS.SETTINGS]: { autoLock: '15m' } };
    const settings = { autoLock: '15m', openMode: 'window', changesSinceExport: 0 };

    await local.set(legacy);
    await expect(vault.getSettings()).resolves.toStrictEqual(settings);

    // Exercise the status fallback independently of any migration by getSettings().
    await local.set(legacy);
    expect((await vault.getStatus()).settings).toStrictEqual(settings);
  });

  it('persists popup mode without invalidating or extending a timed unlock', async () => {
    const { vault, local, session } = createVault();
    const privateKey = await vault.initialize(PASSWORD);
    const { id } = await vault.sealBookmark(LOCAL_BOOKMARK);
    const expiresAt = NOW + FIVE_MINUTES;
    vi.setSystemTime(expiresAt - 1);

    await vault.updateSettings({ openMode: 'popup' }, privateKey);

    const reopened = new VaultService(local, session);
    await expect(reopened.getSettings()).resolves.toStrictEqual({
      autoLock: '5m',
      openMode: 'popup',
      changesSinceExport: 1,
    });
    await expect(readSession(session)).resolves.toMatchObject({ expiresAt });
    const restoredKey = await reopened.restoreSession();
    expect(restoredKey).toBeInstanceOf(CryptoKey);
    await expect(reopened.listBookmarks(restoredKey!)).resolves.toStrictEqual({
      items: [{ ...LOCAL_BOOKMARK, id, savedAt: NOW }],
      failedCount: 0,
    });
  });
});

describe('auto-lock sessions', () => {
  it('does not persist an on-close unlock or restore it in a new service instance', async () => {
    const { vault, local, session } = createVault();
    await vault.initialize(PASSWORD);
    await vault.updateSettings({ autoLock: 'on-close' });
    const entry = await vault.sealBookmark(LOCAL_BOOKMARK);
    const privateKey = await vault.unlock(PASSWORD);

    await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
      items: [{ ...LOCAL_BOOKMARK, id: entry.id, savedAt: NOW }],
      failedCount: 0,
    });
    await expect(vault.getSessionExpiresAt()).resolves.toBeNull();
    await expect(readSession(session)).resolves.toBeUndefined();
    await expect(new VaultService(local, session).restoreSession()).resolves.toBeNull();
  });

  it('persists a five-minute unlock, restores a usable key, and removes the expired session', async () => {
    const { vault, local, session } = createVault();
    await vault.initialize(PASSWORD);
    await vault.updateSettings({ autoLock: '5m' });
    const entry = await vault.sealBookmark(LOCAL_BOOKMARK);
    await vault.lock();
    await vault.unlock(PASSWORD);

    await expect(readSession(session)).resolves.toMatchObject({ expiresAt: NOW + FIVE_MINUTES });
    const reopened = new VaultService(local, session);
    vi.setSystemTime(NOW + FIVE_MINUTES - 1);
    const privateKey = await reopened.restoreSession();
    expect(privateKey).toBeInstanceOf(CryptoKey);
    await expect(reopened.listBookmarks(privateKey!)).resolves.toStrictEqual({
      items: [{ ...LOCAL_BOOKMARK, id: entry.id, savedAt: NOW }],
      failedCount: 0,
    });

    vi.setSystemTime(NOW + 2 * FIVE_MINUTES);
    await expect(reopened.restoreSession()).resolves.toBeNull();
    await expect(readSession(session)).resolves.toBeUndefined();
  });

  it('clears a timed session on switching to on-close and recreates it when switching back with a key', async () => {
    const { vault, local, session } = createVault();
    await vault.initialize(PASSWORD);
    const entry = await vault.sealBookmark(LOCAL_BOOKMARK);
    await expect(readSession(session)).resolves.toMatchObject({ expiresAt: NOW + FIVE_MINUTES });

    await vault.updateSettings({ autoLock: 'on-close' });
    await expect(readSession(session)).resolves.toBeUndefined();
    const privateKey = await vault.unlock(PASSWORD);
    vi.setSystemTime(NOW + 1_000);
    await vault.updateSettings({ autoLock: '5m' }, privateKey);
    await expect(readSession(session)).resolves.toMatchObject({ expiresAt: NOW + 1_000 + FIVE_MINUTES });

    const reopened = new VaultService(local, session);
    const restoredKey = await reopened.restoreSession();
    expect(restoredKey).toBeInstanceOf(CryptoKey);
    await expect(reopened.listBookmarks(restoredKey!)).resolves.toStrictEqual({
      items: [{ ...LOCAL_BOOKMARK, id: entry.id, savedAt: NOW }],
      failedCount: 0,
    });
  });

  it('reports the exact timed session expiry without extending it', async () => {
    const { vault, session } = createVault();
    await vault.initialize(PASSWORD);
    const expiresAt = NOW + FIVE_MINUTES;

    await expect(vault.getSessionExpiresAt()).resolves.toBe(expiresAt);
    vi.setSystemTime(expiresAt - 1);
    await expect(vault.getSessionExpiresAt()).resolves.toBe(expiresAt);
    await expect(readSession(session)).resolves.toMatchObject({ expiresAt });

    vi.setSystemTime(expiresAt);
    await expect(vault.getSessionExpiresAt()).resolves.toBeNull();
  });

  it('reports no session expiry after locking a timed unlock', async () => {
    const { vault } = createVault();
    await vault.initialize(PASSWORD);
    await vault.lock();

    await expect(vault.getSessionExpiresAt()).resolves.toBeNull();
  });

  it('reports time remaining without extending the session and clears it at expiry', async () => {
    const { vault, session } = createVault();
    await vault.initialize(PASSWORD);
    const expiresAt = NOW + FIVE_MINUTES;

    vi.setSystemTime(expiresAt - 1);
    await expect(vault.lockIfExpired()).resolves.toBe(1);
    await expect(readSession(session)).resolves.toMatchObject({ expiresAt });

    vi.setSystemTime(expiresAt);
    await expect(vault.lockIfExpired()).resolves.toBeNull();
    await expect(readSession(session)).resolves.toBeUndefined();
  });
});

describe('backup export and import', () => {
  it('counts bookmark changes until export and persists the export time', async () => {
    const { vault, local, session } = createVault();
    const privateKey = await vault.initialize(PASSWORD);
    const initialStatus = await vault.getStatus();
    expect(initialStatus.settings.changesSinceExport).toBe(0);
    expect(initialStatus.settings.lastExportedAt).toBeUndefined();

    const { id } = await vault.sealBookmark(LOCAL_BOOKMARK);
    expect((await vault.getStatus()).settings.changesSinceExport).toBe(1);
    await vault.updateBookmark(id, { title: 'Updated private bookmark' }, privateKey);
    expect((await vault.getStatus()).settings.changesSinceExport).toBe(2);
    await vault.deleteBookmark(id, privateKey);
    expect((await vault.getStatus()).settings.changesSinceExport).toBe(3);

    const exportedAt = NOW + 1_000;
    vi.setSystemTime(exportedAt);
    await vault.exportBackup(privateKey);
    await expect(new VaultService(local, session).getStatus()).resolves.toMatchObject({
      settings: {
        changesSinceExport: 0,
        lastExportedAt: exportedAt,
      },
    });
  });

  it('exports a valid encrypted backup without plaintext bookmarks', async () => {
    const { entry, backup } = await makeForeignBackup();
    const serialized = JSON.stringify(backup);

    expect(validateBackupObject(JSON.parse(serialized))).toStrictEqual(backup);
    expect(backup.entries).toStrictEqual([entry]);
    for (const value of Object.values(FOREIGN_BOOKMARK)) {
      expect(serialized).not.toContain(value);
    }
  });

  it.each(['fresh', 'initialized'])('replaces a %s vault and leaves it locked', async (destination) => {
    const { entry, backup } = await makeForeignBackup();
    const { vault, session } = createVault();
    if (destination === 'initialized') {
      await vault.initialize(PASSWORD);
      await vault.sealBookmark(LOCAL_BOOKMARK);
      await expect(vault.getStatus()).resolves.toMatchObject({ unlocked: true });
    }

    await expect(vault.importBackup(backup, { mode: 'replace', backupPassword: WRONG_PASSWORD }))
      .rejects.toBeInstanceOf(InvalidPasswordError);

    await expect(vault.importBackup(backup, { mode: 'replace', backupPassword: BACKUP_PASSWORD })).resolves.toStrictEqual({
      added: 1,
      total: 1,
      locked: true,
    });
    await expect(vault.getStatus()).resolves.toMatchObject({ initialized: true, unlocked: false, entryCount: 1 });
    await expect(readSession(session)).resolves.toBeUndefined();
    await expect(vault.restoreSession()).resolves.toBeNull();
    await expect(vault.unlock(PASSWORD)).rejects.toBeInstanceOf(InvalidPasswordError);

    const privateKey = await vault.unlock(BACKUP_PASSWORD);
    await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
      items: [{ ...FOREIGN_BOOKMARK, id: entry.id, savedAt: NOW }],
      failedCount: 0,
    });
  });

  it('restores a fresh vault unlocked and persists a timed session in one import', async () => {
    const { entry, backup } = await makeForeignBackup();
    const { vault, local, session } = createVault();
    const restoredAt = NOW + 1_000;
    vi.setSystemTime(restoredAt);

    const result = await vault.importBackup(backup, {
      mode: 'replace',
      backupPassword: BACKUP_PASSWORD,
      unlockAfter: true,
      requireUninitialized: true,
    });
    if (result.locked !== false) throw new Error('Expected the restored vault to be unlocked.');
    const expected = { items: [{ ...FOREIGN_BOOKMARK, id: entry.id, savedAt: NOW }], failedCount: 0 };
    await expect(vault.listBookmarks(result.privateKey!)).resolves.toStrictEqual(expected);

    await expect(readSession(session)).resolves.toMatchObject({ expiresAt: restoredAt + FIVE_MINUTES });
    const reopened = new VaultService(local, session);
    const restoredKey = await reopened.restoreSession();
    expect(restoredKey).toBeInstanceOf(CryptoKey);
    await expect(reopened.listBookmarks(restoredKey!)).resolves.toStrictEqual(expected);
  });

  it('rejects a fresh-only replacement without overwriting an initialized vault', async () => {
    const { backup } = await makeForeignBackup();
    const { vault } = createVault();
    await vault.initialize(PASSWORD);
    const { id } = await vault.sealBookmark(LOCAL_BOOKMARK);

    await expect(vault.importBackup(backup, {
      mode: 'replace',
      backupPassword: BACKUP_PASSWORD,
      unlockAfter: true,
      requireUninitialized: true,
    })).rejects.toThrow();

    const privateKey = await vault.unlock(PASSWORD);
    await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
      items: [{ ...LOCAL_BOOKMARK, id, savedAt: NOW }],
      failedCount: 0,
    });
  });

  it('merges only new IDs for the same key without a backup password', async () => {
    const { vault } = createVault();
    const privateKey = await vault.initialize(PASSWORD);
    const existing = await vault.sealBookmark(LOCAL_BOOKMARK);
    const backup = await vault.exportBackup(privateKey);
    const savedAt = NOW + 1_000;
    const incomingPayload = { ...FOREIGN_BOOKMARK, savedAt };
    const incoming = await sealPayload(backup.meta.publicKeySpki, incomingPayload);
    const conflicting = await sealPayload(backup.meta.publicKeySpki, incomingPayload, existing.id);
    const entries = [conflicting, incoming];

    vi.setSystemTime(savedAt);
    await expect(vault.importBackup({ ...backup, entries }, { mode: 'merge', currentPrivateKey: privateKey }))
      .resolves.toStrictEqual({ added: 1, total: 2, locked: false });
    await expect(vault.getStatus()).resolves.toMatchObject({
      settings: {
        changesSinceExport: 1,
        lastExportedAt: NOW,
      },
    });
    await expect(vault.importBackup({ ...backup, entries }, { mode: 'merge', currentPrivateKey: privateKey }))
      .resolves.toStrictEqual({ added: 0, total: 2, locked: false });
    expect((await vault.getStatus()).settings.changesSinceExport).toBe(1);
    await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
      items: [
        { ...incomingPayload, id: incoming.id },
        { ...LOCAL_BOOKMARK, id: existing.id, savedAt: NOW },
      ],
      failedCount: 0,
    });
    expect((await vault.exportBackup(privateKey)).entries).toEqual(expect.arrayContaining([existing, incoming]));
  });

  it('rejects a wrong cross-key backup password and re-seals foreign entries for the current vault', async () => {
    const { entry, backup } = await makeForeignBackup();
    const { vault } = createVault();
    const privateKey = await vault.initialize(PASSWORD);
    vi.setSystemTime(NOW + 1_000);
    const localEntry = await vault.sealBookmark(LOCAL_BOOKMARK);
    const beforeMerge = await vault.exportBackup(privateKey);

    await expect(vault.importBackup(backup, {
      mode: 'merge',
      currentPrivateKey: privateKey,
      backupPassword: WRONG_PASSWORD,
    })).rejects.toBeInstanceOf(InvalidPasswordError);
    expect((await vault.exportBackup(privateKey)).entries).toStrictEqual([localEntry]);

    await expect(vault.importBackup(backup, {
      mode: 'merge',
      currentPrivateKey: privateKey,
      backupPassword: BACKUP_PASSWORD,
    })).resolves.toStrictEqual({ added: 1, total: 2, locked: false });
    await expect(vault.listBookmarks(privateKey)).resolves.toStrictEqual({
      items: [
        { ...LOCAL_BOOKMARK, id: localEntry.id, savedAt: NOW + 1_000 },
        { ...FOREIGN_BOOKMARK, id: entry.id, savedAt: NOW },
      ],
      failedCount: 0,
    });
    const afterMerge = await vault.exportBackup(privateKey);
    expect(afterMerge.meta.publicKeySpki).toBe(beforeMerge.meta.publicKeySpki);
    expect(afterMerge.entries.find(({ id }) => id === entry.id)).not.toStrictEqual(entry);
  });

  it('rejects a stale session bound to a different vault public key', async () => {
    const { vault, local, session } = createVault();
    await vault.initialize(PASSWORD);
    const savedSession = await readSession(session);
    expect(savedSession?.publicKeySpki).toBeTruthy();

    // Simulate a mismatched vault meta without clearing session.
    const { backup } = await makeForeignBackup();
    await local.set({ [STORAGE_KEYS.META]: backup.meta });

    await expect(vault.getStatus()).resolves.toMatchObject({ initialized: true, unlocked: false });
    await expect(vault.restoreSession()).resolves.toBeNull();
    await expect(readSession(session)).resolves.toBeUndefined();
  });
});
