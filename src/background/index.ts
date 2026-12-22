import { VaultNotInitializedError } from '../core/crypto';
import { STORAGE_KEYS } from '../core/types';
import { VaultService } from '../core/vault';
import {
  ALARM_NAME,
  MENU_IDS,
  PRIVATE_WINDOW_DENIED,
  callApi,
  createFloatingWindow,
  createStorageAdapter,
  getActiveTab,
  getCenteredFloatingPosition,
  getFloatingWindowUrl,
  getNormalActiveTab,
  getRawApi,
  isSealableUrl,
  registerMessageHandler,
  replaceContextMenus,
  setActionPopup,
  setBadge,
  setCapturedTab,
  updateAutoLockAlarm,
  type FloatingWindowOptions,
  type Tab,
} from '../shared/ext';

const SUCCESS_COLOR = '#2B7A58';
const ERROR_COLOR = '#C44B34';

type FloatingWindowIds = { normal?: number; incognito?: number };

let badgeTimer: ReturnType<typeof setTimeout> | undefined;
let badgeRevision = 0;

function reportError(error: unknown): void {
  console.error('SealMark background operation failed', error);
}

async function flashBadge(text: string, color: string, durationMs = 1800): Promise<void> {
  const revision = ++badgeRevision;
  clearTimeout(badgeTimer);
  await setBadge(text, color);
  if (revision !== badgeRevision) return;
  badgeTimer = setTimeout(() => {
    badgeTimer = undefined;
    void setBadge('', color).catch(reportError);
  }, durationMs);
}

const api = getRawApi();
const local = createStorageAdapter('local');
const session = createStorageAdapter('session');

if (api && local) {
  const vault = new VaultService(local, session);
  const { runtime, tabs, windows } = api;
  const { WINDOW_ID } = STORAGE_KEYS;
  let floatingWindowIds: FloatingWindowIds | undefined;
  let pendingWindowOperation = Promise.resolve();

  async function syncActionOpenMode(): Promise<void> {
    const settings = await vault.getSettings();
    await setActionPopup(settings.openMode);
  }

  async function getFloatingWindowIds(): Promise<FloatingWindowIds> {
    if (floatingWindowIds) return floatingWindowIds;
    const stored = (await session?.get<{ [WINDOW_ID]?: FloatingWindowIds | number }>(WINDOW_ID))?.[WINDOW_ID];
    return floatingWindowIds = typeof stored === 'number' ? { normal: stored } : (stored ?? {});
  }

  async function persistFloatingWindowIds(ids: FloatingWindowIds): Promise<void> {
    if (ids.normal === undefined && ids.incognito === undefined) await session?.remove(WINDOW_ID);
    else await session?.set({ [WINDOW_ID]: ids });
  }

  function queueWindowOperation(operation: () => Promise<void>): Promise<void> {
    // Keep opens and close cleanup from racing window tracking and pending captures.
    const pending = pendingWindowOperation.then(operation);
    pendingWindowOperation = pending.catch(() => {});
    return pending;
  }

  function launchFloatingWindow(sourceTab?: Tab, options?: FloatingWindowOptions, privateMode?: boolean): Promise<void> {
    return queueWindowOperation(async () => {
      const url = getFloatingWindowUrl(options);
      if (!windows || !url) return;

      const tab = sourceTab ?? await getNormalActiveTab(privateMode);
      const incognito = privateMode ?? Boolean(tab?.incognito);
      const mode = incognito ? 'incognito' : 'normal';
      const tabUrl = tab?.url;
      const ids = await getFloatingWindowIds();
      await setCapturedTab(tab && tabUrl && isSealableUrl(tabUrl)
        ? { tabId: tab.id, url: tabUrl, title: tab.title ?? tabUrl, incognito }
        : null);

      try {
        const id = ids[mode];
        if (id !== undefined) {
          const needsNavigation = Boolean(options?.view || options?.action);
          const win = await callApi(windows, windows.get, id, { populate: needsNavigation }).catch(() => undefined);
          if (win && Boolean(win.incognito) === incognito) {
            if (needsNavigation && tabs) {
              const tabId = win.tabs?.[0]?.id;
              if (tabId !== undefined) await callApi(tabs, tabs.update, tabId, { url });
            }
            const position = await getCenteredFloatingPosition(tab?.windowId);
            await callApi(windows, windows.update, id, { focused: true, ...(position ?? {}) });
            void callApi(runtime, runtime.sendMessage, { type: 'REFRESH_ACTIVE_TAB' }).catch(() => {});
            return;
          }
        }

        const win = await createFloatingWindow(url, incognito, tab?.windowId);
        if (win?.id === undefined) {
          await setCapturedTab(null);
          return;
        }
        ids[mode] = win.id;
        await persistFloatingWindowIds(ids);
      } catch (error) {
        await setCapturedTab(null);
        if (error instanceof Error && error.message === PRIVATE_WINDOW_DENIED) await flashBadge('!', ERROR_COLOR);
        throw error;
      }
    });
  }

  async function sealFromBackground(url: string, title: string): Promise<void> {
    if (!isSealableUrl(url)) {
      await flashBadge('!', ERROR_COLOR);
      return;
    }
    try {
      await vault.sealBookmark({ url, title });
    } catch (error) {
      if (!(error instanceof VaultNotInitializedError)) throw error;
      await flashBadge('!', ERROR_COLOR);
      return;
    }
    await flashBadge('✓', SUCCESS_COLOR);
  }

  let menuSetup: Promise<void> | undefined;
  function initializeMenus(): void {
    menuSetup ??= replaceContextMenus([
      { id: MENU_IDS.SEAL_PAGE, title: '密封保存当前页到 SealMark', contexts: ['page'] },
      { id: MENU_IDS.SEAL_LINK, title: '密封保存此链接到 SealMark', contexts: ['link'] },
    ]).catch(reportError).finally(() => { menuSetup = undefined; });
  }

  function initialize(): void {
    initializeMenus();
    void syncActionOpenMode().catch(reportError);
  }

  runtime.onInstalled.addListener(initialize);
  runtime.onStartup.addListener(initialize);
  api.storage?.onChanged?.addListener((changes, areaName) => {
    const settings = changes[STORAGE_KEYS.SETTINGS];
    if (areaName === 'local' && settings && settings.newValue === undefined) {
      void syncActionOpenMode().catch(reportError);
    }
  });

  api.action?.onClicked.addListener((tab) => {
    void launchFloatingWindow(tab).catch((error: unknown) => {
      if (!(error instanceof Error) || error.message !== PRIVATE_WINDOW_DENIED) reportError(error);
    });
  });

  windows?.onRemoved.addListener((windowId) => {
    void queueWindowOperation(async () => {
      const ids = await getFloatingWindowIds();
      if (ids.normal !== windowId && ids.incognito !== windowId) return;
      if (ids.normal === windowId) delete ids.normal;
      if (ids.incognito === windowId) delete ids.incognito;
      await Promise.all([persistFloatingWindowIds(ids), setCapturedTab(null)]);
    }).catch(reportError);
  });

  api.contextMenus?.onClicked.addListener((info, tab) => {
    if (info.menuItemId === MENU_IDS.SEAL_PAGE) {
      const url = tab?.url ?? '';
      void sealFromBackground(url, tab?.title ?? url).catch(reportError);
    } else if (info.menuItemId === MENU_IDS.SEAL_LINK) {
      const url = info.linkUrl ?? '';
      void sealFromBackground(url, info.selectionText || url).catch(reportError);
    }
  });

  api.commands?.onCommand.addListener((command) => {
    if (command !== 'quick-seal') return;
    void getActiveTab()
      .then((tab) => sealFromBackground(tab?.url ?? '', tab?.title ?? ''))
      .catch(reportError);
  });

  api.alarms?.onAlarm.addListener(({ name }) => {
    if (name !== ALARM_NAME) return;
    void vault.lockIfExpired().then((remaining) => {
      if (remaining !== null && remaining > 0) return updateAutoLockAlarm(remaining);
    }).catch(reportError);
  });

  registerMessageHandler((message, sender) => {
    if (typeof message !== 'object' || message === null || !('type' in message)) return;
    switch (message.type) {
      case 'SCHEDULE_AUTOLOCK':
        if ('delayMs' in message && (typeof message.delayMs === 'number' || message.delayMs === null)) {
          return updateAutoLockAlarm(message.delayMs);
        }
        break;
      case 'SYNC_OPEN_MODE':
        if ('openMode' in message && (message.openMode === 'window' || message.openMode === 'popup')) {
          return setActionPopup(message.openMode);
        }
        break;
      case 'OPEN_FLOATING_WINDOW':
        return launchFloatingWindow(undefined, {
          view: 'view' in message && message.view === 'settings' ? message.view : undefined,
          action: 'action' in message && message.action === 'restore' ? message.action : undefined,
        }, sender.tab?.incognito ?? ('incognito' in message && message.incognito === true));
    }
  });

  initialize();
}
