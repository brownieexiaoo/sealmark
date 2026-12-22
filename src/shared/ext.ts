import { STORAGE_KEYS, type CapturedTab, type OpenMode, type StorageAreaLike } from '../core/types';

export const MENU_IDS = {
  SEAL_PAGE: 'sealmark-seal-page',
  SEAL_LINK: 'sealmark-seal-link',
} as const;
export const ALARM_NAME = 'sealmark-autolock';
export const PRIVATE_WINDOW_DENIED = 'PRIVATE_WINDOW_DENIED';

type Callback<T> = (result: T) => void;
type ApiMethod<Args extends unknown[], T> =
  (...args: [...Args, Callback<T>?]) => PromiseLike<T> | void;
interface ApiEvent<Args extends unknown[], T = void> {
  addListener(listener: (...args: Args) => T): void;
}

export interface Tab {
  id?: number;
  url?: string;
  title?: string;
  active?: boolean;
  incognito?: boolean;
  windowId?: number;
}

interface BrowserWindow {
  id?: number;
  type?: 'normal' | 'popup' | 'panel' | 'app' | 'devtools';
  focused?: boolean;
  incognito?: boolean;
  left?: number;
  top?: number;
  width?: number;
  height?: number;
  tabs?: Tab[];
}

interface WindowOptions {
  url: string;
  type?: 'normal' | 'popup';
  width?: number;
  height?: number;
  left?: number;
  top?: number;
  focused?: boolean;
  incognito?: boolean;
}

interface WindowUpdateOptions {
  focused?: boolean;
  left?: number;
  top?: number;
}

interface WindowQuery {
  populate?: boolean;
  windowTypes?: ('normal' | 'popup')[];
}

export interface FloatingWindowOptions {
  view?: 'settings';
  action?: 'restore';
}

type ExtensionMessage =
  | { type: 'SCHEDULE_AUTOLOCK'; delayMs: number | null }
  | { type: 'SYNC_OPEN_MODE'; openMode: OpenMode }
  | ({ type: 'OPEN_FLOATING_WINDOW'; incognito: boolean } & FloatingWindowOptions)
  | { type: 'REFRESH_ACTIVE_TAB' };

interface MessageSender {
  tab?: Tab;
}

interface MenuItem {
  id: string;
  title: string;
  contexts: ('page' | 'link')[];
}

interface NativeStorageArea {
  get: ApiMethod<[string | string[]], Record<string, unknown>>;
  set: ApiMethod<[Record<string, unknown>], void>;
  remove: ApiMethod<[string | string[]], void>;
}

interface ExtensionApi {
  storage?: Partial<Record<'local' | 'session', NativeStorageArea>> & {
    onChanged?: {
      addListener(listener: (changes: Record<string, { oldValue?: unknown; newValue?: unknown }>, areaName: string) => void): void;
      removeListener?(listener: (changes: Record<string, { oldValue?: unknown; newValue?: unknown }>, areaName: string) => void): void;
    };
  };
  tabs?: {
    query: ApiMethod<[{ active: boolean; currentWindow?: boolean; lastFocusedWindow?: boolean }], Tab[]>;
    create: ApiMethod<[{ url: string; windowId?: number; active?: boolean }], Tab>;
    update: ApiMethod<[number, { url: string }], Tab>;
    remove: ApiMethod<[number], void>;
  };
  action?: {
    setBadgeText: ApiMethod<[{ text: string }], void>;
    setBadgeBackgroundColor: ApiMethod<[{ color: string }], void>;
    setPopup: ApiMethod<[{ popup: string }], void>;
    onClicked: ApiEvent<[Tab?]>;
  };
  windows?: {
    create: ApiMethod<[WindowOptions], BrowserWindow | undefined>;
    get: ApiMethod<[number, WindowQuery], BrowserWindow>;
    getCurrent: ApiMethod<[WindowQuery], BrowserWindow>;
    getAll: ApiMethod<[WindowQuery], BrowserWindow[]>;
    update: ApiMethod<[number, WindowUpdateOptions], BrowserWindow>;
    onRemoved: ApiEvent<[number]>;
  };
  alarms?: {
    clear: ApiMethod<[string], boolean>;
    create(name: string, info: { delayInMinutes: number }): PromiseLike<void> | void;
    onAlarm: ApiEvent<[{ name: string }]>;
  };
  commands?: { onCommand: ApiEvent<[string]> };
  contextMenus?: {
    removeAll: ApiMethod<[], void>;
    create(item: MenuItem, callback: () => void): number | string;
    onClicked: ApiEvent<[
      { menuItemId: number | string; linkUrl?: string; selectionText?: string },
      Tab?,
    ]>;
  };
  runtime: {
    lastError?: { message?: string };
    getURL?(path: string): string;
    sendMessage: ApiMethod<[ExtensionMessage], { error: string } | null | undefined>;
    onInstalled: ApiEvent<[]>;
    onStartup: ApiEvent<[]>;
    onMessage: ApiEvent<[unknown, MessageSender, Callback<unknown>], true | void> & {
      removeListener(listener: (message: unknown) => void): void;
    };
  };
}

const globals = globalThis as typeof globalThis & { browser?: ExtensionApi; chrome?: ExtensionApi };
const api = globals.browser ?? globals.chrome;
const usesBrowserApi = globals.browser != null;

function complete<T>(resolve: (value: T) => void, reject: (reason: Error) => void, value: T): void {
  const error = api?.runtime.lastError;
  if (error) reject(new Error(error.message ?? 'WebExtension API call failed'));
  else resolve(value);
}

export async function callApi<Args extends unknown[], T>(
  target: object,
  method: ApiMethod<Args, T>,
  ...args: Args
): Promise<T> {
  const params: [...Args, Callback<T>?] = [...args];
  if (usesBrowserApi) return method.apply(target, params) as PromiseLike<T>;

  return new Promise<T>((resolve, reject) => {
    params.push((value: T) => complete(resolve, reject, value));
    const pending = method.apply(target, params);
    if (pending) void pending.then(resolve, reject);
  });
}

export function getRawApi(): ExtensionApi | undefined {
  return api;
}

export function isFirefoxRuntime(): boolean {
  return usesBrowserApi;
}

export function getExtensionUrl(path: string): string | null {
  return api?.runtime.getURL?.(path) ?? null;
}

export function getFloatingWindowUrl(options: FloatingWindowOptions = {}): string | null {
  const params = new URLSearchParams({ window: '1' });
  if (options.view) params.set('view', options.view);
  if (options.action) params.set('action', options.action);
  return getExtensionUrl(`popup.html?${params}`);
}

const FLOATING_WIDTH = 390;
const FLOATING_HEIGHT = 590;

export async function getCenteredFloatingPosition(
  anchorWindowId?: number,
): Promise<{ left: number; top: number } | undefined> {
  const windows = api?.windows;
  if (!windows) return;

  let anchor: BrowserWindow | undefined;
  if (anchorWindowId !== undefined) {
    anchor = await callApi(windows, windows.get, anchorWindowId, {}).catch(() => undefined);
  }
  if (!anchor || anchor.type !== 'normal') {
    const normalWindows = await callApi(windows, windows.getAll, { windowTypes: ['normal'] }).catch(() => []);
    anchor = normalWindows.find((item) => item.focused) ?? normalWindows.at(-1);
  }
  if (!anchor) return;

  const { left, top, width, height } = anchor;
  if (typeof left !== 'number' || typeof top !== 'number'
    || typeof width !== 'number' || typeof height !== 'number') {
    return;
  }
  return {
    left: Math.round(left + (width - FLOATING_WIDTH) / 2),
    top: Math.round(top + (height - FLOATING_HEIGHT) / 2),
  };
}

export async function createFloatingWindow(
  url: string,
  incognito = false,
  anchorWindowId?: number,
): Promise<BrowserWindow | undefined> {
  const windows = api?.windows;
  if (!windows) {
    if (incognito) throw new Error(PRIVATE_WINDOW_DENIED);
    return;
  }
  const position = await getCenteredFloatingPosition(anchorWindowId);
  const options: WindowOptions = {
    url,
    type: 'popup',
    width: FLOATING_WIDTH,
    height: FLOATING_HEIGHT,
    ...(position ?? {}),
  };

  const created = incognito
    ? await createPrivateWindow(windows, options)
    : await callApi(windows, windows.create, options);
  // Firefox on macOS sometimes ignores left/top during create; apply via update as well.
  if (created?.id !== undefined && position) {
    await callApi(windows, windows.update, created.id, { ...position, focused: true }).catch(() => {});
  }
  return created;
}

async function createPrivateWindow(
  windows: NonNullable<ExtensionApi['windows']>,
  options: WindowOptions,
): Promise<BrowserWindow> {
  const created = await callApi(windows, windows.create, { ...options, incognito: true })
    .catch(() => { throw new Error(PRIVATE_WINDOW_DENIED); });
  if (!created || created.incognito === false) throw new Error(PRIVATE_WINDOW_DENIED);
  return created;
}

export function onVaultStorageChanged(callback: (changedKeys: string[]) => void): () => void {
  const onChanged = api?.storage?.onChanged;
  if (!onChanged) return () => {};
  const listener: Parameters<typeof onChanged.addListener>[0] = (changes, areaName) => {
    if (areaName === 'local') callback(Object.keys(changes));
  };
  onChanged.addListener(listener);
  return () => onChanged.removeListener?.(listener);
}

export function onSessionCleared(callback: () => void): () => void {
  const onChanged = api?.storage?.onChanged;
  if (!onChanged) return () => {};
  const listener = (changes: Record<string, { oldValue?: unknown; newValue?: unknown }>, areaName: string): void => {
    if (areaName !== 'session') return;
    const change = changes[STORAGE_KEYS.SESSION];
    if (change && change.newValue === undefined) callback();
  };
  onChanged.addListener(listener);
  return () => onChanged.removeListener?.(listener);
}

export function createStorageAdapter(areaName: 'local' | 'session'): StorageAreaLike | null {
  const area = api?.storage?.[areaName];
  if (!area) return null;
  return {
    async get<T>(keys: string | string[]): Promise<T> {
      return await callApi(area, area.get, keys) as T;
    },
    set: (items) => callApi(area, area.set, items),
    remove: (keys) => callApi(area, area.remove, keys),
  };
}

export function isSealableUrl(url?: string): boolean {
  if (!url) return false;
  try {
    const { protocol } = new URL(url);
    return protocol === 'http:' || protocol === 'https:' || protocol === 'file:' || protocol === 'ftp:';
  } catch {
    return false;
  }
}

export async function getActiveTab(): Promise<{ url: string; title: string } | null> {
  const tabs = api?.tabs;
  if (!tabs) return null;
  let queried = await callApi(tabs, tabs.query, { active: true, currentWindow: true });
  if (!queried.some((tab) => isSealableUrl(tab.url))) {
    const fallback = await callApi(tabs, tabs.query, { active: true, lastFocusedWindow: true });
    if (fallback.length > 0) queried = fallback;
  }
  const tab = queried.find((item) => isSealableUrl(item.url)) ?? queried[0];
  return tab?.url ? { url: tab.url, title: tab.title ?? tab.url } : null;
}

export async function getCurrentWindowIncognito(): Promise<boolean> {
  const windows = api?.windows;
  if (!windows) return false;
  const current = await callApi(windows, windows.getCurrent, {}).catch(() => undefined);
  return Boolean(current?.incognito);
}

export async function getNormalActiveTab(incognito?: boolean): Promise<Tab | undefined> {
  const windows = api?.windows;
  if (!windows) return;
  const normalWindows = await callApi(windows, windows.getAll, { populate: true, windowTypes: ['normal'] });
  let win: BrowserWindow | undefined;
  for (const candidate of normalWindows) {
    if (incognito !== undefined && Boolean(candidate.incognito) !== incognito) continue;
    win = candidate;
    if (candidate.focused) break;
  }
  return win?.tabs?.find((tab) => tab.active);
}

export async function setCapturedTab(tab: CapturedTab | null): Promise<void> {
  const session = createStorageAdapter('session');
  if (tab) await session?.set({ [STORAGE_KEYS.PENDING_TAB]: tab });
  else await session?.remove(STORAGE_KEYS.PENDING_TAB);
}

export async function getCapturedTab(options?: { live?: boolean; incognito?: boolean }): Promise<CapturedTab | null> {
  const incognito = options?.incognito;
  if (!options?.live) {
    const key = STORAGE_KEYS.PENDING_TAB;
    const session = createStorageAdapter('session');
    const stored = await session?.get<{ [key]?: CapturedTab }>(key);
    const captured = stored?.[key];
    if (captured && isSealableUrl(captured.url)
      && (incognito === undefined || Boolean(captured.incognito) === incognito)) return captured;
  }

  const tab = await getNormalActiveTab(incognito);
  if (!tab?.url || !isSealableUrl(tab.url)) return null;
  return { tabId: tab.id, url: tab.url, title: tab.title ?? tab.url, incognito: tab.incognito };
}

export async function openNewTab(url: string, options?: { incognito?: boolean }): Promise<void> {
  const tabs = api?.tabs;
  const windows = api?.windows;
  const privateRequested = options?.incognito === true;
  if (windows) {
    const current = privateRequested ? undefined : await callApi(windows, windows.getCurrent, {});
    if (privateRequested || current?.type === 'popup') {
      const incognito = privateRequested || Boolean(current?.incognito);
      const normalWindows = await callApi(windows, windows.getAll, { windowTypes: ['normal'] });
      const win = normalWindows.find((item) => Boolean(item.incognito) === incognito);
      if (tabs && win?.id !== undefined) {
        await callApi(tabs, tabs.create, { url, windowId: win.id, active: true });
        await callApi(windows, windows.update, win.id, { focused: true });
      } else if (incognito) {
        await createPrivateWindow(windows, { url, focused: true });
      } else {
        await callApi(windows, windows.create, { url, focused: true, incognito: false });
      }
      return;
    }
  } else if (privateRequested) {
    throw new Error(PRIVATE_WINDOW_DENIED);
  }
  if (tabs) await callApi(tabs, tabs.create, { url });
}

export async function closeTab(tabId: number): Promise<void> {
  const tabs = api?.tabs;
  if (tabs) await callApi(tabs, tabs.remove, tabId);
}

export async function setBadge(text: string, color: string): Promise<void> {
  const action = api?.action;
  if (!action) return;
  await Promise.all([
    callApi(action, action.setBadgeText, { text }),
    callApi(action, action.setBadgeBackgroundColor, { color }),
  ]);
}

export async function replaceContextMenus(items: readonly MenuItem[]): Promise<void> {
  const menus = api?.contextMenus;
  if (!menus) return;
  await callApi(menus, menus.removeAll);
  await Promise.all(items.map((item) => new Promise<void>((resolve, reject) => {
    // create returns the ID synchronously; registration errors arrive in its callback.
    menus.create(item, () => complete(resolve, reject, undefined));
  })));
}

export async function updateAutoLockAlarm(delayMs: number | null): Promise<void> {
  const alarms = api?.alarms;
  if (!alarms) return;
  await callApi(alarms, alarms.clear, ALARM_NAME);
  if (delayMs !== null && Number.isFinite(delayMs) && delayMs > 0) {
    // Older Chrome builds return void and do not accept a callback for create.
    await alarms.create(ALARM_NAME, { delayInMinutes: Math.max(delayMs / 60_000, 0.1) });
  }
}

async function sendRuntimeMessage(message: ExtensionMessage): Promise<void> {
  const runtime = api?.runtime;
  if (!runtime) return;
  const response = await callApi(runtime, runtime.sendMessage, message);
  if (response?.error) throw new Error(response.error);
}

function ignoreMissingReceiver(error: unknown): void {
  if (!(error instanceof Error) || !error.message.includes('Receiving end does not exist')) throw error;
}

export async function scheduleAutoLockAlarm(delayMs: number | null): Promise<void> {
  await Promise.all([
    sendRuntimeMessage({ type: 'SCHEDULE_AUTOLOCK', delayMs }).catch(ignoreMissingReceiver),
    updateAutoLockAlarm(delayMs),
  ]);
}

export async function setActionPopup(mode: OpenMode): Promise<void> {
  const action = api?.action;
  if (action) await callApi(action, action.setPopup, { popup: mode === 'popup' ? 'popup.html' : '' });
}

export async function syncOpenMode(mode: OpenMode): Promise<void> {
  await setActionPopup(mode);
  await sendRuntimeMessage({ type: 'SYNC_OPEN_MODE', openMode: mode }).catch(ignoreMissingReceiver);
}

export async function openFloatingWindow(options?: FloatingWindowOptions): Promise<void> {
  const incognito = await getCurrentWindowIncognito();
  try {
    await sendRuntimeMessage({ type: 'OPEN_FLOATING_WINDOW', ...options, incognito });
  } catch (error) {
    ignoreMissingReceiver(error);
    const url = getFloatingWindowUrl(options);
    if (url) await createFloatingWindow(url, incognito);
  }
}

export function onRefreshActiveTab(callback: () => void): () => void {
  const onMessage = api?.runtime.onMessage;
  if (!onMessage) return () => {};
  const listener = (message: unknown): void => {
    if (typeof message === 'object' && message !== null && 'type' in message
      && message.type === 'REFRESH_ACTIVE_TAB') callback();
  };
  onMessage.addListener(listener);
  return () => onMessage.removeListener(listener);
}

export function registerMessageHandler(
  handler: (message: unknown, sender: MessageSender) => PromiseLike<unknown> | void,
): void {
  api?.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const pending = handler(message, sender);
    if (!pending) return;
    void pending.then(
      (response) => sendResponse(response ?? null),
      (error: unknown) => sendResponse({ error: error instanceof Error ? error.message : String(error) }),
    );
    return true;
  });
}
