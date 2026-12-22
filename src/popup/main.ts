import { InvalidBackupError, InvalidPasswordError } from '../core/crypto';
import { autoLockToMs, DEFAULT_SETTINGS, normalizeTags, STORAGE_KEYS } from '../core/types';
import type { AutoLockMode, DecryptedBookmark, OpenMode, VaultBackupFile, VaultSettings } from '../core/types';
import { VaultService } from '../core/vault';
import {
  closeTab,
  createStorageAdapter,
  getActiveTab,
  getCapturedTab,
  getCurrentWindowIncognito,
  getExtensionUrl,
  isFirefoxRuntime,
  onRefreshActiveTab,
  onSessionCleared,
  onVaultStorageChanged,
  openFloatingWindow,
  openNewTab,
  PRIVATE_WINDOW_DENIED,
  scheduleAutoLockAlarm,
  syncOpenMode,
} from '../shared/ext';

type ViewName = 'loading' | 'setup' | 'locked' | 'unlocked' | 'settings';

interface ActiveTabInfo {
  tabId?: number;
  url: string;
  title: string;
  incognito?: boolean;
}

interface PendingBackup {
  backup: VaultBackupFile;
  sameKey: boolean;
  entryCount: number;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const TOUCH_THROTTLE_MS = 15_000;
const UNTAGGED_FILTER = '__untagged__';
const BACKUP_REMINDER_CHANGES = 10;
const BACKUP_REMINDER_MS = 14 * 86_400_000;
const AUTO_LOCK_MODES: readonly AutoLockMode[] = ['on-close', '1m', '5m', '15m', '30m'];
const OPEN_MODES: readonly OpenMode[] = ['window', 'popup'];
const URL_PARAMS = new URLSearchParams(window.location.search);
const IS_TAB_MODE = URL_PARAMS.get('tab') === '1';
const IS_WINDOW_MODE = URL_PARAMS.get('window') === '1';
const INITIAL_VIEW_PARAM = URL_PARAMS.get('view');
const INITIAL_ACTION_PARAM = URL_PARAMS.get('action');

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function createSvgIcon(iconName: string, className = 'icon'): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', `#icon-${iconName}`);
  svg.appendChild(use);
  return svg;
}

function isSealableUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:'
      || parsed.protocol === 'https:'
      || parsed.protocol === 'file:'
      || parsed.protocol === 'ftp:';
  } catch {
    return false;
  }
}

function normalizeManualUrl(rawInput: string): string | null {
  const trimmed = rawInput.trim();
  if (!trimmed) return null;
  const candidate = /^[a-zA-Z][a-zA-Z\d+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (!parsed.hostname) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

function normalizeUrlForComparison(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl.trim());
    const host = parsed.hostname.toLowerCase();
    const isDefaultPort = (parsed.protocol === 'http:' && parsed.port === '80')
      || (parsed.protocol === 'https:' && parsed.port === '443');
    const port = isDefaultPort || !parsed.port ? '' : `:${parsed.port}`;
    const path = parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, '') : '/';
    return `${parsed.protocol}//${host}${port}${path}${parsed.search}${parsed.hash}`;
  } catch {
    return rawUrl.trim();
  }
}

function formatUrlPreview(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.replace(/^www\./i, '');
    const path = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/$/, '');
    return `${host}${path}${parsed.search}`;
  } catch {
    return rawUrl;
  }
}

function deriveFallbackTitle(rawUrl: string): string {
  const preview = formatUrlPreview(rawUrl);
  return preview || rawUrl;
}

function formatDateDash(timestamp: number): string {
  const date = new Date(timestamp);
  const yyyy = date.getFullYear();
  const mm = String(date.getMonth() + 1).padStart(2, '0');
  const dd = String(date.getDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

function formatRelativeTime(timestamp: number): string {
  const now = Date.now();
  const diffMs = now - timestamp;
  if (diffMs < 60_000) return '刚刚';
  if (diffMs < 3_600_000) return `${Math.floor(diffMs / 60_000)} 分钟前`;

  const today = new Date(now);
  const startOfToday = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
  const startOfYesterday = startOfToday - 86_400_000;

  if (timestamp >= startOfToday) {
    return `${Math.floor(diffMs / 3_600_000)} 小时前`;
  }
  if (timestamp >= startOfYesterday) {
    return '昨天';
  }

  return formatDateDash(timestamp);
}

function formatDateCompact(date: Date): string {
  const yyyy = date.getFullYear();
  const mm = String(date.getMonth() + 1).padStart(2, '0');
  const dd = String(date.getDate()).padStart(2, '0');
  return `${yyyy}${mm}${dd}`;
}

function evaluatePasswordStrength(password: string): { level: 0 | 1 | 2 | 3 | 4; label: string } {
  if (password.length === 0) return { level: 0, label: '' };
  if (password.length < 4) return { level: 1, label: '至少 4 位' };
  if (password.length < 8) return { level: 1, label: '较弱（建议 8 位以上）' };

  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/\d/.test(password)) classes++;
  if (/[^A-Za-z0-9]/.test(password)) classes++;

  const score = classes + (password.length >= 12 ? 1 : 0);
  if (score <= 2) return { level: 2, label: '一般' };
  if (score === 3) return { level: 3, label: '良好' };
  return { level: 4, label: '强' };
}

function updateStrengthMeter(meterEl: HTMLElement, labelEl: HTMLElement, password: string): void {
  const { level, label } = evaluatePasswordStrength(password);
  meterEl.dataset.level = String(level);
  labelEl.textContent = label;
}

async function copyToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to legacy copy command.
    }
  }
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    textarea.remove();
    return ok;
  } catch {
    return false;
  }
}

function setInlineError(el: HTMLElement, message: string | null): void {
  if (message) {
    el.textContent = message;
    el.hidden = false;
  } else {
    el.textContent = '';
    el.hidden = true;
  }
}

function isAutoLockMode(value: string | undefined): value is AutoLockMode {
  return value !== undefined && (AUTO_LOCK_MODES as readonly string[]).includes(value);
}

function isOpenMode(value: string | undefined): value is OpenMode {
  return value !== undefined && (OPEN_MODES as readonly string[]).includes(value);
}

function isPrivateWindowDeniedError(error: unknown): boolean {
  if (error === PRIVATE_WINDOW_DENIED) return true;
  if (error instanceof Error) {
    return error.message === PRIVATE_WINDOW_DENIED
      || error.message.includes(PRIVATE_WINDOW_DENIED)
      || (error as { code?: unknown }).code === PRIVATE_WINDOW_DENIED;
  }
  return false;
}

function isEditableElement(el: Element | null): boolean {
  if (!el) return false;
  const tag = el.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  return (el as HTMLElement).isContentEditable;
}

// --- Application Controller ---

const localStorageArea = createStorageAdapter('local');
const sessionStorageArea = createStorageAdapter('session');
const vault = new VaultService(localStorageArea!, sessionStorageArea);

const appShell = getEl<HTMLElement>('app');
const views: Record<ViewName, HTMLElement> = {
  loading: getEl<HTMLElement>('view-loading'),
  setup: getEl<HTMLElement>('view-setup'),
  locked: getEl<HTMLElement>('view-locked'),
  unlocked: getEl<HTMLElement>('view-unlocked'),
  settings: getEl<HTMLElement>('view-settings'),
};

// Setup elements
const setupTitle = getEl<HTMLElement>('setup-title');
const setupForm = getEl<HTMLFormElement>('setup-form');
const setupPasswordInput = getEl<HTMLInputElement>('setup-password');
const setupConfirmInput = getEl<HTMLInputElement>('setup-confirm');
const setupStrengthMeter = getEl<HTMLElement>('setup-strength-meter');
const setupStrengthLabel = getEl<HTMLElement>('setup-strength-label');
const setupError = getEl<HTMLElement>('setup-error');
const setupSubmitBtn = getEl<HTMLButtonElement>('setup-submit');
const setupRestoreEntry = getEl<HTMLElement>('setup-restore-entry');
const setupRestorePrompt = getEl<HTMLElement>('setup-restore-prompt');
const setupRestoreBtn = getEl<HTMLButtonElement>('setup-restore-btn');
const setupRestoreFileError = getEl<HTMLElement>('setup-restore-file-error');
const setupRestoreFileInput = getEl<HTMLInputElement>('setup-restore-file');
const setupRestorePanel = getEl<HTMLElement>('setup-restore-panel');
const setupRestoreForm = getEl<HTMLFormElement>('setup-restore-form');
const setupRestoreCount = getEl<HTMLElement>('setup-restore-count');
const setupRestorePasswordInput = getEl<HTMLInputElement>('setup-restore-password');
const setupRestoreError = getEl<HTMLElement>('setup-restore-error');
const setupRestoreSubmitBtn = getEl<HTMLButtonElement>('setup-restore-submit');
const setupRestoreCancelBtn = getEl<HTMLButtonElement>('setup-restore-cancel');

// Locked view elements
const lockedCountLabel = getEl<HTMLElement>('locked-count-label');
const lockedPopoutBtn = getEl<HTMLButtonElement>('locked-popout-btn');
const lockedDropForm = getEl<HTMLFormElement>('locked-drop-form');
const lockedDropModeToggle = getEl<HTMLButtonElement>('locked-drop-mode-toggle');
const lockedTabPreview = getEl<HTMLElement>('locked-tab-preview');
const lockedTabTitle = getEl<HTMLElement>('locked-tab-title');
const lockedTabUrl = getEl<HTMLElement>('locked-tab-url');
const lockedManualFields = getEl<HTMLElement>('locked-manual-fields');
const lockedNonsealableHint = getEl<HTMLElement>('locked-nonsealable-hint');
const lockedManualUrl = getEl<HTMLInputElement>('locked-manual-url');
const lockedManualTitle = getEl<HTMLInputElement>('locked-manual-title');
const lockedNoteToggle = getEl<HTMLButtonElement>('locked-note-toggle');
const lockedTagsInput = getEl<HTMLInputElement>('locked-tags-input');
const lockedTagsPreview = getEl<HTMLElement>('locked-tags-preview');
const lockedNoteInput = getEl<HTMLInputElement>('locked-note-input');
const lockedDropError = getEl<HTMLElement>('locked-drop-error');
const lockedDropSubmit = getEl<HTMLButtonElement>('locked-drop-submit');
const lockedDropBtnLabel = getEl<HTMLElement>('locked-drop-btn-label');
const lockedDropCloseBtn = getEl<HTMLButtonElement>('locked-drop-close-btn');
const lockedDropConfirm = getEl<HTMLElement>('locked-drop-confirm');
const lockedDropConfirmText = getEl<HTMLElement>('locked-drop-confirm-text');

const unlockForm = getEl<HTMLFormElement>('unlock-form');
const unlockPasswordInput = getEl<HTMLInputElement>('unlock-password');
const unlockSubmitBtn = getEl<HTMLButtonElement>('unlock-submit');
const unlockError = getEl<HTMLElement>('unlock-error');

// Unlocked inbox elements
const inboxSearchInput = getEl<HTMLInputElement>('inbox-search');
const inboxSearchClearBtn = getEl<HTMLButtonElement>('inbox-search-clear');
const inboxQuickSealToggle = getEl<HTMLButtonElement>('inbox-quick-seal-toggle');
const inboxPopoutBtn = getEl<HTMLButtonElement>('inbox-popout-btn');
const inboxSettingsBtn = getEl<HTMLButtonElement>('inbox-settings-btn');
const inboxLockBtn = getEl<HTMLButtonElement>('inbox-lock-btn');
const tagFilterBar = getEl<HTMLElement>('tag-filter-bar');
const inboxDropDrawer = getEl<HTMLElement>('inbox-drop-drawer');
const inboxDropForm = getEl<HTMLFormElement>('inbox-drop-form');
const inboxDropModeToggle = getEl<HTMLButtonElement>('inbox-drop-mode-toggle');
const inboxTabPreview = getEl<HTMLElement>('inbox-tab-preview');
const inboxTabTitle = getEl<HTMLElement>('inbox-tab-title');
const inboxTabUrl = getEl<HTMLElement>('inbox-tab-url');
const inboxManualFields = getEl<HTMLElement>('inbox-manual-fields');
const inboxManualUrl = getEl<HTMLInputElement>('inbox-manual-url');
const inboxManualTitle = getEl<HTMLInputElement>('inbox-manual-title');
const inboxTagsInput = getEl<HTMLInputElement>('inbox-tags-input');
const inboxTagsPreview = getEl<HTMLElement>('inbox-tags-preview');
const inboxTagsSuggestions = getEl<HTMLElement>('inbox-tags-suggestions');
const inboxDupHint = getEl<HTMLElement>('inbox-dup-hint');
const inboxNoteInput = getEl<HTMLInputElement>('inbox-note-input');
const inboxDropSubmit = getEl<HTMLButtonElement>('inbox-drop-submit');
const inboxDropCloseBtn = getEl<HTMLButtonElement>('inbox-drop-close-btn');
const inboxDropError = getEl<HTMLElement>('inbox-drop-error');
const inboxCountBar = getEl<HTMLElement>('inbox-count-bar');
const inboxCountText = getEl<HTMLElement>('inbox-count-text');
const inboxListWrap = getEl<HTMLElement>('inbox-list-wrap');
const bookmarkListEl = getEl<HTMLUListElement>('bookmark-list');
const inboxEmptyEl = getEl<HTMLElement>('inbox-empty');
const inboxEmptyTitle = getEl<HTMLElement>('inbox-empty-title');
const inboxEmptyDesc = getEl<HTMLElement>('inbox-empty-desc');
const inboxEmptySealBtn = getEl<HTMLButtonElement>('inbox-empty-seal-btn');
const inboxClearSearchBtn = getEl<HTMLButtonElement>('inbox-clear-search');

// Settings elements
const settingsBackBtn = getEl<HTMLButtonElement>('settings-back-btn');
const autolockGroup = getEl<HTMLElement>('autolock-group');
const openmodeGroup = getEl<HTMLElement>('openmode-group');
const backupExportBtn = getEl<HTMLButtonElement>('backup-export-btn');
const backupImportBtn = getEl<HTMLButtonElement>('backup-import-btn');
const backupFileInput = getEl<HTMLInputElement>('backup-file-input');
const backupFreshnessEl = getEl<HTMLElement>('backup-freshness');
const backupError = getEl<HTMLElement>('backup-error');
const backupImportPanel = getEl<HTMLElement>('backup-import-panel');
const importSummaryCount = getEl<HTMLElement>('import-summary-count');
const importSummaryKey = getEl<HTMLElement>('import-summary-key');
const importPasswordWrap = getEl<HTMLElement>('import-password-wrap');
const importBackupPassword = getEl<HTMLInputElement>('import-backup-password');
const importReplaceWarn = getEl<HTMLElement>('import-replace-warn');
const importPanelError = getEl<HTMLElement>('import-panel-error');
const importMergeBtn = getEl<HTMLButtonElement>('import-merge-btn');
const importReplaceBtn = getEl<HTMLButtonElement>('import-replace-btn');
const importCancelBtn = getEl<HTMLButtonElement>('import-cancel-btn');

const changePwDetails = getEl<HTMLDetailsElement>('change-pw-details');
const changePwForm = getEl<HTMLFormElement>('change-pw-form');
const changePwCurrent = getEl<HTMLInputElement>('change-pw-current');
const changePwNew = getEl<HTMLInputElement>('change-pw-new');
const changePwConfirm = getEl<HTMLInputElement>('change-pw-confirm');
const changePwStrengthMeter = getEl<HTMLElement>('change-pw-strength-meter');
const changePwStrengthLabel = getEl<HTMLElement>('change-pw-strength-label');
const changePwError = getEl<HTMLElement>('change-pw-error');
const changePwSubmitBtn = getEl<HTMLButtonElement>('change-pw-submit');

const wipeVaultBtn = getEl<HTMLButtonElement>('wipe-vault-btn');
const wipeCancelBtn = getEl<HTMLButtonElement>('wipe-cancel-btn');

// Toast element
const toastEl = getEl<HTMLElement>('toast');

// Password toggle buttons
const pwToggleButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('.pw-toggle-btn[data-pw-target]'));

// Runtime state
let currentView: ViewName = 'loading';
let currentPrivateKey: CryptoKey | null = null;
let currentSettings: VaultSettings = { ...DEFAULT_SETTINGS };
let currentPublicKeySpki: string | null = null;
let currentMetaUpdatedAt: number | null = null;
let currentWindowIncognito = false;
let localMetaMutationDepth = 0;
let authRevision = 0;
let entryCount = 0;
let bookmarks: DecryptedBookmark[] = [];
let searchQuery = '';
let selectedTag: string | null = null;
let editingBookmarkId: string | null = null;
let activeTab: ActiveTabInfo | null = null;

// Drop form state
let lockedManualMode = false;
let inboxManualMode = false;

// Ephemeral UI confirmation state
let confirmingDeleteId: string | null = null;
let deleteConfirmTimer: number | null = null;
let lockedConfirmTimer: number | null = null;
let pendingBackup: PendingBackup | null = null;
let pendingSetupBackup: VaultBackupFile | null = null;
let replaceConfirmArmed = false;
let wipeConfirmArmed = false;
let wipeResetTimer: number | null = null;
let toastTimer: number | null = null;
let lastTouchTime = 0;
let sessionExpiresAt: number | null = null;
let autoLockTimer: number | null = null;

// --- Password visibility toggles ---

function setPasswordInputVisible(input: HTMLInputElement, visible: boolean): void {
  input.type = visible ? 'text' : 'password';
  const toggleBtn = pwToggleButtons.find((btn) => btn.dataset.pwTarget === input.id);
  if (!toggleBtn) return;
  toggleBtn.setAttribute('aria-pressed', visible ? 'true' : 'false');
  toggleBtn.setAttribute('aria-label', visible ? '隐藏密码' : '显示密码');
  toggleBtn.title = visible ? '隐藏密码' : '显示密码';
  toggleBtn.replaceChildren(createSvgIcon(visible ? 'eye-off' : 'eye', 'icon icon-sm'));
}

function resetAllPasswordToggles(): void {
  for (const btn of pwToggleButtons) {
    const targetId = btn.dataset.pwTarget;
    if (!targetId) continue;
    const input = document.getElementById(targetId) as HTMLInputElement | null;
    if (input) setPasswordInputVisible(input, false);
  }
}

for (const btn of pwToggleButtons) {
  btn.addEventListener('click', () => {
    const targetId = btn.dataset.pwTarget;
    if (!targetId) return;
    const input = document.getElementById(targetId) as HTMLInputElement | null;
    if (!input) return;
    const willShow = input.type === 'password';
    const selStart = input.selectionStart;
    const selEnd = input.selectionEnd;
    setPasswordInputVisible(input, willShow);
    input.focus();
    if (selStart !== null && selEnd !== null) {
      try {
        input.setSelectionRange(selStart, selEnd);
      } catch {
        // Ignore if input does not support selection range.
      }
    }
  });
}

// --- Auto-lock & session lifecycle ---

function clearInPopupAutoLock(): void {
  sessionExpiresAt = null;
  if (autoLockTimer !== null) {
    window.clearTimeout(autoLockTimer);
    autoLockTimer = null;
  }
}

function armInPopupAutoLock(delayMs: number | null): void {
  clearInPopupAutoLock();
  if (delayMs === null || delayMs <= 0) return;
  sessionExpiresAt = Date.now() + delayMs;
  autoLockTimer = window.setTimeout(() => {
    autoLockTimer = null;
    if (!currentPrivateKey) return;
    const rev = authRevision;
    void vault.getSessionExpiresAt().then((expiresAt) => {
      if (rev !== authRevision || !currentPrivateKey) return;
      if (expiresAt !== null && expiresAt > Date.now()) {
        armInPopupAutoLock(expiresAt - Date.now());
        return;
      }
      void handleLock(true);
    }).catch(() => {
      if (rev === authRevision && currentPrivateKey) {
        void handleLock(true);
      }
    });
  }, delayMs);
}

function isSessionExpiredLocally(): boolean {
  if (currentSettings.autoLock === 'on-close') return false;
  if (sessionExpiresAt !== null && Date.now() >= sessionExpiresAt) {
    if (!sessionStorageArea) {
      void handleLock(true);
      return true;
    }
    const rev = authRevision;
    void vault.getSessionExpiresAt().then((expiresAt) => {
      if (rev !== authRevision || !currentPrivateKey) return;
      if (expiresAt !== null && expiresAt > Date.now()) {
        armInPopupAutoLock(expiresAt - Date.now());
      } else {
        void handleLock(true);
      }
    }).catch(() => {
      if (rev === authRevision && currentPrivateKey) {
        void handleLock(true);
      }
    });
  }
  return false;
}

function purgeSensitiveDom(): void {
  bookmarkListEl.replaceChildren();
  tagFilterBar.replaceChildren();
  tagFilterBar.hidden = true;
  inboxCountBar.hidden = true;
  inboxTagsSuggestions.replaceChildren();
  inboxTagsSuggestions.hidden = true;
  inboxDupHint.hidden = true;
  unlockPasswordInput.value = '';
  setupRestorePasswordInput.value = '';
  changePwCurrent.value = '';
  changePwNew.value = '';
  changePwConfirm.value = '';
  updateStrengthMeter(changePwStrengthMeter, changePwStrengthLabel, '');
  changePwDetails.open = false;
  importBackupPassword.value = '';
  resetAllPasswordToggles();
  lockedTagsInput.value = '';
  lockedTagsInput.hidden = true;
  lockedTagsPreview.replaceChildren();
  lockedTagsPreview.hidden = true;
  lockedNoteInput.value = '';
  lockedNoteInput.hidden = true;
  lockedNoteToggle.textContent = '+ 标签 / 备注';
  inboxTagsInput.value = '';
  inboxTagsPreview.replaceChildren();
  inboxTagsPreview.hidden = true;
  inboxNoteInput.value = '';
  inboxSearchClearBtn.hidden = true;
}

function isImeEvent(event: KeyboardEvent | InputEvent): boolean {
  return event.isComposing || ('keyCode' in event && event.keyCode === 229);
}

// On macOS Firefox/Zen, hiding a focused <input type="password"> can leave
// macOS Secure Input Mode stuck on, blocking Chinese IME in subsequent text inputs.
// Clearing the value, switching type -> text while still visible, and blurring
// forces Gecko IMEStateManager to exit PASSWORD state cleanly.
function releasePasswordSecureInput(...inputs: HTMLInputElement[]): Promise<void> {
  for (const input of inputs) {
    input.value = '';
    if (input.type === 'password') {
      input.type = 'text';
    }
    input.blur();
  }
  return new Promise((resolve) => {
    window.requestAnimationFrame(() => {
      for (const input of inputs) {
        setPasswordInputVisible(input, false);
      }
      resolve();
    });
  });
}

function removeTagFromInput(input: HTMLInputElement, tagToRemove: string): void {
  const key = tagToRemove.toLowerCase();
  const next = normalizeTags(input.value).filter((t) => t.toLowerCase() !== key);
  input.value = next.join(' ');
}

function renderTagPreview(
  container: HTMLElement,
  rawValue: string,
  onRemove?: (tag: string) => void,
): void {
  const parsed = normalizeTags(rawValue);
  if (parsed.length === 0) {
    container.replaceChildren();
    container.hidden = true;
    return;
  }
  const fragment = document.createDocumentFragment();
  for (const tag of parsed) {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'tag-preview-chip';
    chip.title = `移除标签 #${tag}`;
    chip.setAttribute('aria-label', `移除标签 ${tag}`);

    const labelSpan = document.createElement('span');
    labelSpan.textContent = `#${tag}`;
    const removeSpan = document.createElement('span');
    removeSpan.className = 'tag-preview-remove';
    removeSpan.setAttribute('aria-hidden', 'true');
    removeSpan.textContent = '×';
    chip.append(labelSpan, removeSpan);

    chip.addEventListener('click', (event) => {
      event.preventDefault();
      event.stopPropagation();
      onRemove?.(tag);
    });
    fragment.appendChild(chip);
  }
  container.replaceChildren(fragment);
  container.hidden = false;
}

function popoutToWindow(): void {
  void openFloatingWindow().then(() => window.close()).catch(() => {
    showToast('打开独立小窗口失败，请重试', 'danger');
  });
}

function showToast(message: string, variant: 'default' | 'sage' | 'danger' = 'default'): void {
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
    toastTimer = null;
  }
  toastEl.textContent = message;
  toastEl.classList.remove('is-sage', 'is-danger');
  if (variant === 'sage') toastEl.classList.add('is-sage');
  if (variant === 'danger') toastEl.classList.add('is-danger');
  toastEl.hidden = false;
  toastTimer = window.setTimeout(() => {
    toastEl.hidden = true;
    toastTimer = null;
  }, 2600);
}

// --- Backup freshness & badge ---

function needsBackupReminder(): boolean {
  if (entryCount <= 0) return false;
  const last = currentSettings.lastExportedAt;
  const changes = currentSettings.changesSinceExport ?? 0;
  return !last || changes >= BACKUP_REMINDER_CHANGES || (Date.now() - last > BACKUP_REMINDER_MS);
}

function updateBackupFreshnessUI(): void {
  inboxSettingsBtn.classList.toggle('has-badge', needsBackupReminder());
  const last = currentSettings.lastExportedAt;
  const changes = currentSettings.changesSinceExport ?? 0;
  if (!last) {
    backupFreshnessEl.textContent = '尚未导出过备份';
  } else if (changes > 0) {
    backupFreshnessEl.textContent = `上次备份：${formatDateDash(last)} · 之后有 ${changes} 项变更`;
  } else {
    backupFreshnessEl.textContent = `上次备份：${formatDateDash(last)} · 已是最新`;
  }
}

async function refreshMetaSnapshot(): Promise<void> {
  const meta = await vault.getMeta();
  currentPublicKeySpki = meta?.publicKeySpki ?? null;
  currentMetaUpdatedAt = meta?.updatedAt ?? null;
}

function setView(next: ViewName): void {
  if (next === 'settings' && !currentPrivateKey) {
    next = 'locked';
  }
  if (next !== 'unlocked') {
    editingBookmarkId = null;
  }
  currentView = next;
  appShell.dataset.view = next;
  (Object.keys(views) as ViewName[]).forEach((name) => {
    views[name].hidden = name !== next;
  });

  if (next === 'setup') {
    if (setupRestorePanel.hidden) {
      setupPasswordInput.focus();
    } else {
      setupRestorePasswordInput.focus();
    }
  } else if (next === 'locked') {
    updateLockedHeader();
    renderLockedDropTarget();
    // Avoid auto-focusing the password field on macOS Firefox/Zen popups,
    // which triggers Secure Input Mode and blocks Chinese IME in tag/note fields.
  } else if (next === 'unlocked') {
    renderBookmarks();
    updateBackupFreshnessUI();
    if (editingBookmarkId === null) {
      inboxSearchInput.focus();
    }
  } else if (next === 'settings') {
    syncSettingsUI();
  }
}

function updateLockedHeader(): void {
  lockedCountLabel.textContent = entryCount > 0 ? `已锁定 · ${entryCount} 条` : '已锁定';
}

async function refreshActiveTab(live = false): Promise<void> {
  try {
    const tab = IS_WINDOW_MODE
      ? await getCapturedTab({ live, incognito: currentWindowIncognito })
      : await getActiveTab();
    if (tab && isSealableUrl(tab.url)) {
      activeTab = tab;
      if (!live) {
        lockedManualMode = false;
        inboxManualMode = false;
      }
    } else {
      activeTab = null;
      lockedManualMode = true;
      inboxManualMode = true;
    }
  } catch {
    activeTab = null;
    lockedManualMode = true;
    inboxManualMode = true;
  }
}

function renderLockedDropTarget(): void {
  const hasSealableTab = activeTab !== null;
  const useManual = !hasSealableTab || lockedManualMode;
  const canCloseTab = !useManual && activeTab?.tabId !== undefined;

  lockedTabPreview.hidden = useManual;
  lockedManualFields.hidden = !useManual;
  lockedNonsealableHint.hidden = hasSealableTab;
  lockedDropModeToggle.hidden = !hasSealableTab;
  lockedDropModeToggle.textContent = useManual ? '使用当前页' : '手动输入';
  lockedDropBtnLabel.textContent = useManual ? '密封存入' : '密封存入当前页';
  lockedDropCloseBtn.hidden = !canCloseTab;

  if (activeTab) {
    lockedTabTitle.textContent = activeTab.title.trim() || deriveFallbackTitle(activeTab.url);
    lockedTabUrl.textContent = formatUrlPreview(activeTab.url);
  }
}

function renderInboxDropTarget(): void {
  const hasSealableTab = activeTab !== null;
  const useManual = !hasSealableTab || inboxManualMode;
  const canCloseTab = !useManual && activeTab?.tabId !== undefined;

  inboxTabPreview.hidden = useManual;
  inboxManualFields.hidden = !useManual;
  inboxDropModeToggle.hidden = !hasSealableTab;
  inboxDropModeToggle.textContent = useManual ? '使用当前页' : '手动输入';
  inboxDropCloseBtn.hidden = !canCloseTab;

  if (activeTab) {
    inboxTabTitle.textContent = activeTab.title.trim() || deriveFallbackTitle(activeTab.url);
    inboxTabUrl.textContent = formatUrlPreview(activeTab.url);
  }
  updateInboxDupHint();
}

function updateInboxDupHint(): void {
  if (inboxDropDrawer.hidden || !currentPrivateKey) {
    inboxDupHint.hidden = true;
    return;
  }
  const useManual = !activeTab || inboxManualMode;
  const candidateUrl = useManual
    ? normalizeManualUrl(inboxManualUrl.value)
    : activeTab?.url ?? null;
  if (!candidateUrl) {
    inboxDupHint.hidden = true;
    return;
  }
  const normalized = normalizeUrlForComparison(candidateUrl);
  const exists = bookmarks.some((item) => normalizeUrlForComparison(item.url) === normalized);
  inboxDupHint.hidden = !exists;
}

async function syncAutoLockAlarm(settings: VaultSettings, isUnlocked: boolean): Promise<void> {
  const delayMs = isUnlocked ? autoLockToMs(settings.autoLock) : null;
  try {
    await scheduleAutoLockAlarm(delayMs);
  } catch {
    // Alarm scheduling failure should not block core vault operations.
  }
}

function touchSessionThrottled(force = false): void {
  if (!currentPrivateKey) return;
  if (isSessionExpiredLocally()) return;
  const now = Date.now();
  if (!force && now - lastTouchTime < TOUCH_THROTTLE_MS) return;
  lastTouchTime = now;

  if (currentSettings.autoLock === 'on-close') return;
  armInPopupAutoLock(autoLockToMs(currentSettings.autoLock));

  const rev = authRevision;
  void vault.touchSession().then((expiresAt) => {
    if (rev !== authRevision || !currentPrivateKey) return;
    if (expiresAt === null && sessionStorageArea !== null) {
      // Session expired while popup remained open.
      void handleLock(true);
      return;
    }
    if (expiresAt !== null) {
      armInPopupAutoLock(Math.max(0, expiresAt - Date.now()));
    }
    void syncAutoLockAlarm(currentSettings, true);
  }).catch(() => {
    // Ignore transient touch failures.
  });
}

async function loadUnlockedBookmarks(privateKey: CryptoKey, expectedRevision = authRevision): Promise<void> {
  const [{ items, failedCount }, settings] = await Promise.all([
    vault.listBookmarks(privateKey),
    vault.getSettings(),
  ]);
  if (expectedRevision !== authRevision || currentPrivateKey !== privateKey) return;
  bookmarks = items;
  entryCount = items.length + failedCount;
  currentSettings = settings;
  reconcileSelectedTag();
  renderBookmarks();
  updateBackupFreshnessUI();
  if (!inboxDropDrawer.hidden) {
    updateInboxDupHint();
  }
  if (failedCount > 0) {
    showToast(`有 ${failedCount} 条书签无法用当前密钥解密`, 'danger');
  }
}

async function enterUnlockedState(privateKey: CryptoKey, targetView: 'unlocked' | 'settings' = 'unlocked'): Promise<void> {
  const rev = ++authRevision;
  currentPrivateKey = privateKey;
  selectedTag = null;
  editingBookmarkId = null;
  const [settings] = await Promise.all([
    vault.getSettings(),
    refreshMetaSnapshot(),
  ]);
  if (rev !== authRevision) return;
  currentSettings = settings;
  lastTouchTime = Date.now();
  armInPopupAutoLock(autoLockToMs(currentSettings.autoLock));
  await syncAutoLockAlarm(currentSettings, true);
  await loadUnlockedBookmarks(privateKey, rev);
  if (rev !== authRevision) return;
  closeInboxDropDrawer();
  resetImportPanel();
  resetWipeConfirm();
  setView(targetView);
}

async function handleLock(expired = false): Promise<void> {
  const rev = ++authRevision;
  clearInPopupAutoLock();
  currentPrivateKey = null;
  bookmarks = [];
  searchQuery = '';
  selectedTag = null;
  editingBookmarkId = null;
  inboxSearchInput.value = '';
  purgeSensitiveDom();
  clearDeleteConfirm();
  closeInboxDropDrawer();
  resetImportPanel();
  resetWipeConfirm();
  await vault.lock();
  await syncAutoLockAlarm(currentSettings, false);

  const [status] = await Promise.all([
    vault.getStatus(),
    refreshMetaSnapshot(),
    refreshActiveTab(),
  ]);
  if (rev !== authRevision) return;
  entryCount = status.entryCount;
  currentSettings = status.settings;

  setInlineError(unlockError, null);
  if (!status.initialized) {
    resetSetupRestorePanel();
    setView('setup');
  } else {
    setView('locked');
  }
  if (expired) {
    showToast('会话已超时并自动锁定');
  }
}

// --- Tag helpers & bookmark list rendering (strictly textContent, never innerHTML) ---

function clearDeleteConfirm(): void {
  confirmingDeleteId = null;
  if (deleteConfirmTimer !== null) {
    window.clearTimeout(deleteConfirmTimer);
    deleteConfirmTimer = null;
  }
}

function getVaultTagStats(): Array<{ tag: string; count: number }> {
  const counts = new Map<string, { tag: string; count: number }>();
  for (const item of bookmarks) {
    if (!item.tags?.length) continue;
    const seenInItem = new Set<string>();
    for (const tag of item.tags) {
      const key = tag.toLowerCase();
      if (seenInItem.has(key)) continue;
      seenInItem.add(key);
      const existing = counts.get(key);
      if (existing) {
        existing.count += 1;
      } else {
        counts.set(key, { tag, count: 1 });
      }
    }
  }
  return Array.from(counts.values()).sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag));
}

function getUntaggedCount(): number {
  let count = 0;
  for (const item of bookmarks) {
    if (!item.tags?.length) count += 1;
  }
  return count;
}

function reconcileSelectedTag(): void {
  if (selectedTag === null) return;
  if (selectedTag === UNTAGGED_FILTER) {
    const hasTagged = bookmarks.some((item) => Boolean(item.tags?.length));
    const hasUntagged = bookmarks.some((item) => !item.tags?.length);
    if (!hasTagged || !hasUntagged) {
      selectedTag = null;
    }
    return;
  }
  const target = selectedTag.toLowerCase();
  const stillExists = bookmarks.some((item) => item.tags?.some((t) => t.toLowerCase() === target));
  if (!stillExists) {
    selectedTag = null;
  }
}

function toggleTagFilter(tag: string | null, restorePillKey?: string): void {
  if (tag === null) {
    selectedTag = null;
  } else if (tag === UNTAGGED_FILTER) {
    selectedTag = selectedTag === UNTAGGED_FILTER ? null : UNTAGGED_FILTER;
  } else if (selectedTag !== null && selectedTag.toLowerCase() === tag.toLowerCase()) {
    selectedTag = null;
  } else {
    selectedTag = tag;
  }
  touchSessionThrottled();
  renderBookmarks();
  if (restorePillKey !== undefined && !tagFilterBar.hidden) {
    const pills = tagFilterBar.querySelectorAll<HTMLButtonElement>('.tag-pill');
    for (const pill of pills) {
      if (pill.dataset.filterKey === restorePillKey) {
        pill.focus();
        break;
      }
    }
  }
}

function toggleTagInInput(input: HTMLInputElement, tag: string): void {
  const current = normalizeTags(input.value);
  const key = tag.toLowerCase();
  const exists = current.some((t) => t.toLowerCase() === key);
  const next = exists ? current.filter((t) => t.toLowerCase() !== key) : [...current, tag];
  input.value = next.join(' ');
}

function syncTagSuggestionState(container: HTMLElement, inputValue: string): void {
  const activeKeys = new Set(normalizeTags(inputValue).map((t) => t.toLowerCase()));
  const chips = container.querySelectorAll<HTMLButtonElement>('.tag-suggestion-chip');
  chips.forEach((chip) => {
    const active = activeKeys.has((chip.dataset.tag ?? '').toLowerCase());
    chip.classList.toggle('is-active', active);
    chip.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
}

function populateTagSuggestions(
  container: HTMLElement,
  input: HTMLInputElement,
  tags: readonly string[],
  onChange?: () => void,
): void {
  if (tags.length === 0) {
    container.replaceChildren();
    container.hidden = true;
    return;
  }

  const fragment = document.createDocumentFragment();
  for (const tag of tags) {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'tag-suggestion-chip';
    chip.dataset.tag = tag;
    chip.textContent = `#${tag}`;
    chip.addEventListener('click', (event) => {
      event.preventDefault();
      event.stopPropagation();
      touchSessionThrottled();
      toggleTagInInput(input, tag);
      syncTagSuggestionState(container, input.value);
      onChange?.();
      input.focus();
    });
    fragment.appendChild(chip);
  }
  container.replaceChildren(fragment);
  container.hidden = false;
  syncTagSuggestionState(container, input.value);
}

function updateTagFilterFade(): void {
  if (tagFilterBar.hidden) {
    tagFilterBar.classList.remove('has-overflow-left', 'has-overflow-right');
    return;
  }
  const hasOverflow = tagFilterBar.scrollWidth > tagFilterBar.clientWidth + 2;
  const showLeft = hasOverflow && tagFilterBar.scrollLeft > 2;
  const showRight = hasOverflow
    && tagFilterBar.scrollLeft + tagFilterBar.clientWidth < tagFilterBar.scrollWidth - 2;
  tagFilterBar.classList.toggle('has-overflow-left', showLeft);
  tagFilterBar.classList.toggle('has-overflow-right', showRight);
}

function renderTagFilterBar(): void {
  const stats = getVaultTagStats();
  if (stats.length === 0) {
    tagFilterBar.replaceChildren();
    tagFilterBar.hidden = true;
    updateTagFilterFade();
    return;
  }

  const untaggedCount = getUntaggedCount();
  const fragment = document.createDocumentFragment();

  const allBtn = document.createElement('button');
  allBtn.type = 'button';
  allBtn.dataset.filterKey = '__all__';
  allBtn.className = selectedTag === null ? 'tag-pill is-active' : 'tag-pill';
  allBtn.setAttribute('aria-pressed', selectedTag === null ? 'true' : 'false');
  allBtn.textContent = '全部';
  allBtn.addEventListener('click', () => {
    if (isSessionExpiredLocally()) return;
    toggleTagFilter(null, '__all__');
  });
  fragment.appendChild(allBtn);

  const selectedLower = selectedTag && selectedTag !== UNTAGGED_FILTER
    ? selectedTag.toLowerCase()
    : null;

  for (const { tag, count } of stats) {
    const isActive = selectedLower !== null && tag.toLowerCase() === selectedLower;
    const filterKey = `tag:${tag.toLowerCase()}`;
    const pill = document.createElement('button');
    pill.type = 'button';
    pill.dataset.filterKey = filterKey;
    pill.className = isActive ? 'tag-pill is-active' : 'tag-pill';
    pill.setAttribute('aria-pressed', isActive ? 'true' : 'false');

    const labelSpan = document.createElement('span');
    labelSpan.textContent = `#${tag}`;
    const countSpan = document.createElement('span');
    countSpan.className = 'tag-pill-count';
    countSpan.textContent = String(count);

    pill.append(labelSpan, countSpan);
    pill.addEventListener('click', () => {
      if (isSessionExpiredLocally()) return;
      toggleTagFilter(tag, filterKey);
    });
    fragment.appendChild(pill);
  }

  if (untaggedCount > 0) {
    const isUntaggedActive = selectedTag === UNTAGGED_FILTER;
    const untaggedBtn = document.createElement('button');
    untaggedBtn.type = 'button';
    untaggedBtn.dataset.filterKey = UNTAGGED_FILTER;
    untaggedBtn.className = isUntaggedActive ? 'tag-pill is-active' : 'tag-pill';
    untaggedBtn.setAttribute('aria-pressed', isUntaggedActive ? 'true' : 'false');

    const labelSpan = document.createElement('span');
    labelSpan.textContent = '无标签';
    const countSpan = document.createElement('span');
    countSpan.className = 'tag-pill-count';
    countSpan.textContent = String(untaggedCount);

    untaggedBtn.append(labelSpan, countSpan);
    untaggedBtn.addEventListener('click', () => {
      if (isSessionExpiredLocally()) return;
      toggleTagFilter(UNTAGGED_FILTER, UNTAGGED_FILTER);
    });
    fragment.appendChild(untaggedBtn);
  }

  tagFilterBar.replaceChildren(fragment);
  tagFilterBar.hidden = false;
  window.requestAnimationFrame(updateTagFilterFade);
}

function getFilteredBookmarks(): DecryptedBookmark[] {
  const q = searchQuery.trim().toLowerCase();
  const filterTag = selectedTag;
  if (!q && !filterTag) return bookmarks;

  const activeTagLower = filterTag && filterTag !== UNTAGGED_FILTER
    ? filterTag.toLowerCase()
    : null;

  return bookmarks.filter((item) => {
    if (filterTag === UNTAGGED_FILTER) {
      if (item.tags && item.tags.length > 0) return false;
    } else if (activeTagLower !== null) {
      const hasSelectedTag = item.tags?.some((t) => t.toLowerCase() === activeTagLower) ?? false;
      if (!hasSelectedTag) return false;
    }
    if (!q) return true;
    const titleMatch = item.title.toLowerCase().includes(q);
    const urlMatch = item.url.toLowerCase().includes(q);
    const noteMatch = item.note ? item.note.toLowerCase().includes(q) : false;
    const tagMatch = item.tags ? item.tags.some((t) => t.toLowerCase().includes(q)) : false;
    return titleMatch || urlMatch || noteMatch || tagMatch;
  });
}

function openBookmarkUrl(item: DecryptedBookmark, incognito = false): void {
  if (isSessionExpiredLocally()) return;
  touchSessionThrottled();
  if (!isSealableUrl(item.url)) {
    showToast('该书签链接协议不支持直接打开', 'danger');
    return;
  }
  void openNewTab(item.url, incognito ? { incognito: true } : undefined).catch((error: unknown) => {
    if (incognito && isPrivateWindowDeniedError(error)) {
      showToast('请先在浏览器扩展设置中允许 SealMark 在隐私/无痕窗口运行', 'danger');
      return;
    }
    showToast('浏览器限制无法直接打开此链接，请点击复制网址', 'danger');
  });
}

function focusBookmarkRowControl(id: string, selector: string): void {
  const row = bookmarkListEl.querySelector<HTMLLIElement>(`.bookmark-item[data-id="${CSS.escape(id)}"]`);
  row?.querySelector<HTMLElement>(selector)?.focus();
}

function createBookmarkRow(item: DecryptedBookmark, vaultTags: readonly string[]): HTMLLIElement {
  const li = document.createElement('li');
  li.className = 'bookmark-item';
  li.dataset.id = item.id;

  const isConfirming = confirmingDeleteId === item.id;
  const isEditing = editingBookmarkId === item.id;
  if (isConfirming) {
    li.classList.add('is-confirming');
  }
  if (isEditing) {
    li.classList.add('is-editing');
  }

  const row = document.createElement('div');
  row.className = 'bookmark-row';

  const content = document.createElement('div');
  content.className = 'bookmark-content';

  // Primary clickable area: opens bookmark URL (Shift+Click opens incognito)
  const openBtn = document.createElement('button');
  openBtn.type = 'button';
  openBtn.className = 'bookmark-open';
  openBtn.title = `${item.url}\nShift+点击在无痕/隐私窗口打开`;
  openBtn.addEventListener('click', (event) => {
    openBookmarkUrl(item, event.shiftKey);
  });

  const head = document.createElement('div');
  head.className = 'bookmark-head';

  const titleSpan = document.createElement('span');
  titleSpan.className = 'bookmark-title';
  titleSpan.textContent = item.title || deriveFallbackTitle(item.url);

  const timeSpan = document.createElement('span');
  timeSpan.className = 'bookmark-time';
  timeSpan.textContent = formatRelativeTime(item.savedAt);

  head.append(titleSpan, timeSpan);

  const urlDiv = document.createElement('div');
  urlDiv.className = 'bookmark-url';
  urlDiv.textContent = formatUrlPreview(item.url);

  openBtn.append(head, urlDiv);
  content.appendChild(openBtn);

  if (item.tags?.length) {
    const tagsDiv = document.createElement('div');
    tagsDiv.className = 'bookmark-tags';
    const selectedLower = selectedTag && selectedTag !== UNTAGGED_FILTER
      ? selectedTag.toLowerCase()
      : null;

    for (const tag of item.tags) {
      const chip = document.createElement('button');
      chip.type = 'button';
      const active = selectedLower !== null && tag.toLowerCase() === selectedLower;
      chip.className = active ? 'bookmark-tag-chip is-active' : 'bookmark-tag-chip';
      chip.setAttribute('aria-pressed', active ? 'true' : 'false');
      chip.textContent = `#${tag}`;
      chip.addEventListener('click', (event) => {
        event.stopPropagation();
        if (isSessionExpiredLocally()) return;
        toggleTagFilter(tag, `tag:${tag.toLowerCase()}`);
      });
      tagsDiv.appendChild(chip);
    }
    content.appendChild(tagsDiv);
  }

  if (item.note) {
    const noteDiv = document.createElement('div');
    noteDiv.className = 'bookmark-note';
    noteDiv.textContent = item.note;
    noteDiv.title = item.note;
    noteDiv.addEventListener('click', (event) => {
      event.stopPropagation();
      noteDiv.classList.toggle('is-expanded');
    });
    content.appendChild(noteDiv);
  }

  // Hover/focus action buttons: Incognito Open, Edit, Copy URL & inline two-step Delete
  const actions = document.createElement('div');
  actions.className = 'bookmark-actions';

  const incognitoBtn = document.createElement('button');
  incognitoBtn.type = 'button';
  incognitoBtn.className = 'bookmark-action-btn';
  incognitoBtn.title = '在无痕/隐私窗口打开 (Shift+点击)';
  incognitoBtn.setAttribute('aria-label', '在无痕/隐私窗口打开');
  incognitoBtn.appendChild(createSvgIcon('incognito', 'icon icon-sm'));
  incognitoBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    openBookmarkUrl(item, true);
  });

  const editBtn = document.createElement('button');
  editBtn.type = 'button';
  editBtn.className = isEditing ? 'bookmark-action-btn is-active' : 'bookmark-action-btn';
  editBtn.title = '编辑书签';
  editBtn.setAttribute('aria-label', '编辑书签');
  editBtn.setAttribute('aria-expanded', isEditing ? 'true' : 'false');
  editBtn.dataset.action = 'edit';
  editBtn.appendChild(createSvgIcon('edit', 'icon icon-sm'));

  editBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    if (isSessionExpiredLocally()) return;
    touchSessionThrottled();
    clearDeleteConfirm();
    editingBookmarkId = editingBookmarkId === item.id ? null : item.id;
    renderBookmarks();
    if (editingBookmarkId === item.id) {
      const titleInput = bookmarkListEl.querySelector<HTMLInputElement>('.bookmark-editor input[data-field="title"]');
      if (titleInput) {
        titleInput.focus();
        const len = titleInput.value.length;
        titleInput.setSelectionRange(len, len);
      }
    } else {
      focusBookmarkRowControl(item.id, '[data-action="edit"]');
    }
  });

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'bookmark-action-btn';
  copyBtn.title = '复制网址';
  copyBtn.setAttribute('aria-label', '复制网址');
  copyBtn.appendChild(createSvgIcon('copy', 'icon icon-sm'));

  copyBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    if (isSessionExpiredLocally()) return;
    touchSessionThrottled();
    void copyToClipboard(item.url).then((ok) => {
      if (!ok) {
        showToast('复制失败', 'danger');
        return;
      }
      li.classList.add('is-copied');
      copyBtn.classList.add('is-copied');
      copyBtn.replaceChildren(createSvgIcon('check', 'icon icon-sm'));
      window.setTimeout(() => {
        li.classList.remove('is-copied');
        copyBtn.classList.remove('is-copied');
        copyBtn.replaceChildren(createSvgIcon('copy', 'icon icon-sm'));
      }, 1300);
    });
  });

  const deleteBtn = document.createElement('button');
  deleteBtn.type = 'button';
  deleteBtn.className = isConfirming ? 'bookmark-action-btn is-danger-confirm' : 'bookmark-action-btn';
  if (isConfirming) {
    deleteBtn.textContent = '确认删除';
    deleteBtn.setAttribute('aria-label', '确认删除此书签');
  } else {
    deleteBtn.title = '删除';
    deleteBtn.setAttribute('aria-label', '删除书签');
    deleteBtn.appendChild(createSvgIcon('trash', 'icon icon-sm'));
  }

  deleteBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    if (isSessionExpiredLocally()) return;
    touchSessionThrottled();

    if (confirmingDeleteId !== item.id) {
      clearDeleteConfirm();
      confirmingDeleteId = item.id;
      deleteConfirmTimer = window.setTimeout(() => {
        clearDeleteConfirm();
        renderBookmarks();
      }, 4500);
      renderBookmarks();
      focusBookmarkRowControl(item.id, '.is-danger-confirm');
      return;
    }

    if (!currentPrivateKey) return;
    const key = currentPrivateKey;
    clearDeleteConfirm();
    if (editingBookmarkId === item.id) {
      editingBookmarkId = null;
    }
    void vault.deleteBookmark(item.id, key).then(async () => {
      bookmarks = bookmarks.filter((b) => b.id !== item.id);
      entryCount = Math.max(0, entryCount - 1);
      currentSettings = await vault.getSettings();
      reconcileSelectedTag();
      renderBookmarks();
      updateBackupFreshnessUI();
      updateInboxDupHint();
      showToast('已删除书签');
    }).catch(() => {
      showToast('删除失败，请重试', 'danger');
    });
  });

  actions.append(incognitoBtn, editBtn, copyBtn, deleteBtn);
  row.append(content, actions);
  li.appendChild(row);

  if (isEditing) {
    const editorForm = document.createElement('form');
    editorForm.className = 'bookmark-editor';
    editorForm.noValidate = true;

    const titleField = document.createElement('div');
    titleField.className = 'bookmark-editor-field';
    const titleLabel = document.createElement('label');
    titleLabel.className = 'bookmark-editor-label';
    const titleId = `edit-title-${item.id}`;
    titleLabel.htmlFor = titleId;
    titleLabel.textContent = '标题';
    const titleInput = document.createElement('input');
    titleInput.id = titleId;
    titleInput.type = 'text';
    titleInput.className = 'input input-xs';
    titleInput.dataset.field = 'title';
    titleInput.placeholder = '输入书签标题';
    titleInput.autocomplete = 'off';
    titleInput.value = item.title;
    titleField.append(titleLabel, titleInput);

    const tagsField = document.createElement('div');
    tagsField.className = 'bookmark-editor-field';
    const tagsLabel = document.createElement('label');
    tagsLabel.className = 'bookmark-editor-label';
    const tagsId = `edit-tags-${item.id}`;
    tagsLabel.htmlFor = tagsId;
    tagsLabel.textContent = '标签';
    const tagInput = document.createElement('input');
    tagInput.id = tagsId;
    tagInput.type = 'text';
    tagInput.className = 'input input-xs';
    tagInput.dataset.field = 'tags';
    tagInput.placeholder = '多个标签用空格或逗号分隔（最多 20 个）';
    tagInput.autocomplete = 'off';
    tagInput.value = (item.tags ?? []).join(' ');

    const previewDiv = document.createElement('div');
    previewDiv.className = 'tag-preview-row';

    const suggestionsDiv = document.createElement('div');
    suggestionsDiv.className = 'tag-suggestions';

    const syncEditorTagsUi = () => {
      renderTagPreview(previewDiv, tagInput.value, (tag) => {
        touchSessionThrottled();
        removeTagFromInput(tagInput, tag);
        syncEditorTagsUi();
        tagInput.focus();
      });
      if (vaultTags.length > 0) syncTagSuggestionState(suggestionsDiv, tagInput.value);
    };

    syncEditorTagsUi();
    tagsField.append(tagsLabel, tagInput, previewDiv);
    if (vaultTags.length > 0) {
      populateTagSuggestions(suggestionsDiv, tagInput, vaultTags, syncEditorTagsUi);
      tagsField.appendChild(suggestionsDiv);
    }

    const noteField = document.createElement('div');
    noteField.className = 'bookmark-editor-field';
    const noteLabel = document.createElement('label');
    noteLabel.className = 'bookmark-editor-label';
    const noteId = `edit-note-${item.id}`;
    noteLabel.htmlFor = noteId;
    noteLabel.textContent = '备注';
    const noteInput = document.createElement('input');
    noteInput.id = noteId;
    noteInput.type = 'text';
    noteInput.className = 'input input-xs';
    noteInput.dataset.field = 'note';
    noteInput.placeholder = '添加一句私密备注（可选）';
    noteInput.autocomplete = 'off';
    noteInput.value = item.note ?? '';
    noteField.append(noteLabel, noteInput);

    const footer = document.createElement('div');
    footer.className = 'bookmark-editor-footer';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn-text';
    cancelBtn.textContent = '取消';
    cancelBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      editingBookmarkId = null;
      renderBookmarks();
      focusBookmarkRowControl(item.id, '[data-action="edit"]');
    });

    const saveBtn = document.createElement('button');
    saveBtn.type = 'submit';
    saveBtn.className = 'btn btn-primary btn-xs';
    saveBtn.textContent = '保存';

    footer.append(cancelBtn, saveBtn);
    editorForm.append(titleField, tagsField, noteField, footer);

    tagInput.addEventListener('input', (event) => {
      if (isImeEvent(event as InputEvent)) return;
      syncEditorTagsUi();
    });
    tagInput.addEventListener('compositionend', syncEditorTagsUi);

    const onEditorKeydown = (event: KeyboardEvent) => {
      if (isImeEvent(event)) {
        if (event.key === 'Enter') event.preventDefault();
        return;
      }
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        editingBookmarkId = null;
        renderBookmarks();
        focusBookmarkRowControl(item.id, '[data-action="edit"]');
      }
    };
    titleInput.addEventListener('keydown', onEditorKeydown);
    tagInput.addEventListener('keydown', onEditorKeydown);
    noteInput.addEventListener('keydown', onEditorKeydown);

    editorForm.addEventListener('submit', (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (!currentPrivateKey || isSessionExpiredLocally()) return;
      touchSessionThrottled();

      const key = currentPrivateKey;
      const nextTitle = titleInput.value.trim() || deriveFallbackTitle(item.url);
      const nextTags = normalizeTags(tagInput.value);
      const nextNote = noteInput.value.trim();
      saveBtn.disabled = true;
      cancelBtn.disabled = true;

      void vault.updateBookmark(item.id, { title: nextTitle, tags: nextTags, note: nextNote }, key).then(async (updated) => {
        bookmarks = bookmarks.map((b) => (b.id === item.id ? updated : b));
        editingBookmarkId = null;
        currentSettings = await vault.getSettings();
        reconcileSelectedTag();
        renderBookmarks();
        updateBackupFreshnessUI();
        focusBookmarkRowControl(item.id, '.bookmark-open');
        showToast('书签已更新', 'sage');
      }).catch(() => {
        saveBtn.disabled = false;
        cancelBtn.disabled = false;
        showToast('更新书签失败，请重试', 'danger');
      });
    });

    li.appendChild(editorForm);
  }

  return li;
}

function renderBookmarks(): void {
  reconcileSelectedTag();
  renderTagFilterBar();

  const vaultTags = getVaultTagStats().map((s) => s.tag);
  const filtered = getFilteredBookmarks();
  const fragment = document.createDocumentFragment();
  for (const item of filtered) {
    fragment.appendChild(createBookmarkRow(item, vaultTags));
  }
  bookmarkListEl.replaceChildren(fragment);

  const hasQuery = searchQuery.trim().length > 0;
  const hasTag = selectedTag !== null;
  const hasFilter = hasQuery || hasTag;
  inboxSearchClearBtn.hidden = inboxSearchInput.value.length === 0;

  if (bookmarks.length > 0) {
    inboxCountBar.hidden = false;
    inboxCountText.textContent = hasFilter
      ? `显示 ${filtered.length} / ${bookmarks.length} 条`
      : `共 ${bookmarks.length} 条`;
  } else {
    inboxCountBar.hidden = true;
    inboxCountText.textContent = '';
  }

  const hasItems = filtered.length > 0;
  bookmarkListEl.hidden = !hasItems;
  inboxEmptyEl.hidden = hasItems;

  if (!hasItems) {
    if (hasFilter) {
      inboxEmptyTitle.textContent = '未找到匹配书签';
      if (hasQuery && selectedTag === UNTAGGED_FILTER) {
        inboxEmptyDesc.textContent = '无标签书签中没有匹配当前关键词的条目';
        inboxClearSearchBtn.textContent = '清除筛选与搜索';
      } else if (selectedTag === UNTAGGED_FILTER) {
        inboxEmptyDesc.textContent = '暂无无标签书签';
        inboxClearSearchBtn.textContent = '清除标签筛选';
      } else if (hasQuery && hasTag) {
        inboxEmptyDesc.textContent = `标签 #${selectedTag} 下没有匹配当前关键词的书签`;
        inboxClearSearchBtn.textContent = '清除筛选与搜索';
      } else if (hasTag) {
        inboxEmptyDesc.textContent = `标签 #${selectedTag} 下暂无书签`;
        inboxClearSearchBtn.textContent = '清除标签筛选';
      } else {
        inboxEmptyDesc.textContent = '换个关键词试试，支持匹配标题、网址、标签与备注';
        inboxClearSearchBtn.textContent = '清除搜索条件';
      }
      inboxClearSearchBtn.hidden = false;
      inboxEmptySealBtn.hidden = true;
    } else {
      inboxEmptyTitle.textContent = '暂无加密书签';
      inboxEmptyDesc.textContent = '点击下方按钮或右上角密封图标，或在锁定状态下免密存入';
      inboxClearSearchBtn.hidden = true;
      inboxEmptySealBtn.hidden = false;
    }
  }
}

// --- Unlocked quick-seal drawer ---

function closeInboxDropDrawer(): void {
  inboxDropDrawer.hidden = true;
  inboxQuickSealToggle.setAttribute('aria-expanded', 'false');
  inboxTagsInput.value = '';
  inboxTagsPreview.replaceChildren();
  inboxTagsPreview.hidden = true;
  inboxTagsSuggestions.replaceChildren();
  inboxTagsSuggestions.hidden = true;
  inboxDupHint.hidden = true;
  setInlineError(inboxDropError, null);
}

const syncInboxTagsUi = () => {
  renderTagPreview(inboxTagsPreview, inboxTagsInput.value, (tag) => {
    touchSessionThrottled();
    removeTagFromInput(inboxTagsInput, tag);
    syncInboxTagsUi();
    inboxTagsInput.focus();
  });
  syncTagSuggestionState(inboxTagsSuggestions, inboxTagsInput.value);
};

async function toggleInboxDropDrawer(): Promise<void> {
  const willOpen = inboxDropDrawer.hidden;
  if (!willOpen) {
    closeInboxDropDrawer();
    return;
  }
  if (editingBookmarkId !== null) {
    editingBookmarkId = null;
    renderBookmarks();
  }
  await refreshActiveTab();
  inboxManualUrl.value = '';
  inboxManualTitle.value = '';
  inboxTagsInput.value = '';
  inboxNoteInput.value = '';
  const vaultTags = getVaultTagStats().map((s) => s.tag);
  populateTagSuggestions(inboxTagsSuggestions, inboxTagsInput, vaultTags, syncInboxTagsUi);
  syncInboxTagsUi();
  setInlineError(inboxDropError, null);
  inboxDropDrawer.hidden = false;
  inboxQuickSealToggle.setAttribute('aria-expanded', 'true');
  renderInboxDropTarget();
  if (!activeTab || inboxManualMode) {
    inboxManualUrl.focus();
  } else {
    inboxTagsInput.focus();
  }
}

// --- Setup restore helpers ---

function resetSetupRestorePanel(): void {
  pendingSetupBackup = null;
  setupRestorePasswordInput.value = '';
  setPasswordInputVisible(setupRestorePasswordInput, false);
  setupRestoreFileInput.value = '';
  setInlineError(setupRestoreError, null);
  setInlineError(setupRestoreFileError, null);
  setupRestorePanel.hidden = true;
  setupForm.hidden = false;
  setupRestoreEntry.hidden = false;
  setupRestorePrompt.hidden = true;
  setupRestoreBtn.classList.remove('is-highlighted');
  setupTitle.textContent = '创建加密收藏库';
}

// --- Settings helpers ---

function syncSettingsUI(): void {
  const buttons = autolockGroup.querySelectorAll<HTMLButtonElement>('[data-autolock]');
  buttons.forEach((btn) => {
    const active = btn.dataset.autolock === currentSettings.autoLock;
    btn.setAttribute('aria-checked', active ? 'true' : 'false');
    btn.tabIndex = active ? 0 : -1;
  });

  const openModeButtons = openmodeGroup.querySelectorAll<HTMLButtonElement>('[data-openmode]');
  openModeButtons.forEach((btn) => {
    const active = btn.dataset.openmode === currentSettings.openMode;
    btn.setAttribute('aria-checked', active ? 'true' : 'false');
    btn.tabIndex = active ? 0 : -1;
  });

  updateBackupFreshnessUI();
}

function setupRadiogroupKeyboard(group: HTMLElement): void {
  group.addEventListener('keydown', (event) => {
    if (isImeEvent(event)) return;
    const radios = Array.from(group.querySelectorAll<HTMLButtonElement>('[role="radio"]'));
    if (radios.length === 0) return;
    const currentIndex = radios.indexOf(document.activeElement as HTMLButtonElement);
    if (currentIndex === -1) return;

    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      nextIndex = (currentIndex + 1) % radios.length;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      nextIndex = (currentIndex - 1 + radios.length) % radios.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = radios.length - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      radios[nextIndex].focus();
      radios[nextIndex].click();
    }
  });
}

setupRadiogroupKeyboard(autolockGroup);
setupRadiogroupKeyboard(openmodeGroup);

function resetImportPanel(): void {
  pendingBackup = null;
  replaceConfirmArmed = false;
  backupImportPanel.hidden = true;
  importPasswordWrap.hidden = true;
  importBackupPassword.value = '';
  setPasswordInputVisible(importBackupPassword, false);
  importReplaceWarn.hidden = true;
  importReplaceBtn.textContent = '替换当前密库';
  importReplaceBtn.className = 'btn btn-danger-outline btn-sm';
  setInlineError(importPanelError, null);
  setInlineError(backupError, null);
  backupFileInput.value = '';
}

function resetWipeConfirm(): void {
  wipeConfirmArmed = false;
  if (wipeResetTimer !== null) {
    window.clearTimeout(wipeResetTimer);
    wipeResetTimer = null;
  }
  wipeVaultBtn.textContent = '清空密库';
  wipeVaultBtn.className = 'btn btn-danger-outline btn-sm';
  wipeCancelBtn.hidden = true;
}

// --- Event Listeners ---

// View 1: Setup
setupPasswordInput.addEventListener('input', () => {
  updateStrengthMeter(setupStrengthMeter, setupStrengthLabel, setupPasswordInput.value);
  setInlineError(setupError, null);
});

setupConfirmInput.addEventListener('input', () => {
  setInlineError(setupError, null);
});

setupForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const password = setupPasswordInput.value;
  const confirm = setupConfirmInput.value;

  if (password.length < 4) {
    setInlineError(setupError, '主密码至少需要 4 位字符');
    setupPasswordInput.focus();
    return;
  }
  if (password !== confirm) {
    setInlineError(setupError, '两次输入的密码不一致');
    setupConfirmInput.focus();
    return;
  }

  setupSubmitBtn.disabled = true;
  setInlineError(setupError, null);
  localMetaMutationDepth += 1;

  void vault.initialize(password).then(async (privateKey) => {
    await releasePasswordSecureInput(setupPasswordInput, setupConfirmInput);
    updateStrengthMeter(setupStrengthMeter, setupStrengthLabel, '');
    resetSetupRestorePanel();
    await enterUnlockedState(privateKey);
    showToast('密库已创建', 'sage');
  }).catch((error: unknown) => {
    setInlineError(setupError, error instanceof Error ? error.message : '初始化失败，请重试');
  }).finally(() => {
    localMetaMutationDepth = Math.max(0, localMetaMutationDepth - 1);
    setupSubmitBtn.disabled = false;
  });
});

setupRestoreBtn.addEventListener('click', () => {
  setInlineError(setupRestoreFileError, null);
  // Firefox closes toolbar popups when OS file dialogs open (Mozilla bug 1292701).
  if (isFirefoxRuntime() && !IS_TAB_MODE && !IS_WINDOW_MODE) {
    const tabUrl = getExtensionUrl('popup.html?tab=1&action=restore');
    if (tabUrl) {
      void openNewTab(tabUrl);
      window.close();
      return;
    }
  }
  setupRestoreFileInput.value = '';
  setupRestoreFileInput.click();
});

setupRestoreFileInput.addEventListener('change', () => {
  const file = setupRestoreFileInput.files?.[0];
  if (!file) return;

  setInlineError(setupRestoreFileError, null);
  setInlineError(setupRestoreError, null);

  void file.text().then((rawText) => vault.inspectBackup(rawText)).then((result) => {
    pendingSetupBackup = result.backup;
    setupRestoreCount.textContent = `检测到 ${result.entryCount} 条加密书签`;
    setupRestorePasswordInput.value = '';
    setPasswordInputVisible(setupRestorePasswordInput, false);
    setupForm.hidden = true;
    setupRestoreEntry.hidden = true;
    setupRestorePrompt.hidden = true;
    setupRestoreBtn.classList.remove('is-highlighted');
    setupTitle.textContent = '从加密备份恢复';
    setupRestorePanel.hidden = false;
    setupRestorePasswordInput.focus();
  }).catch((error: unknown) => {
    if (error instanceof InvalidBackupError) {
      setInlineError(setupRestoreFileError, '备份文件格式无效或已损坏');
    } else {
      setInlineError(setupRestoreFileError, '无法读取所选备份文件');
    }
  });
});

setupRestorePasswordInput.addEventListener('input', () => {
  setInlineError(setupRestoreError, null);
});

setupRestoreCancelBtn.addEventListener('click', () => {
  resetSetupRestorePanel();
  setupPasswordInput.focus();
});

setupRestoreForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (!pendingSetupBackup) return;

  const backupPassword = setupRestorePasswordInput.value;
  if (!backupPassword) {
    setInlineError(setupRestoreError, '请输入该备份的主密码');
    setupRestorePasswordInput.focus();
    return;
  }

  const backup = pendingSetupBackup;
  setupRestoreSubmitBtn.disabled = true;
  setupRestoreCancelBtn.disabled = true;
  setInlineError(setupRestoreError, null);
  localMetaMutationDepth += 1;

  void vault.importBackup(backup, {
    mode: 'replace',
    backupPassword,
    unlockAfter: true,
    requireUninitialized: true,
  }).then(async (res) => {
    const privateKey = res.privateKey!;
    await releasePasswordSecureInput(setupPasswordInput, setupConfirmInput, setupRestorePasswordInput);
    updateStrengthMeter(setupStrengthMeter, setupStrengthLabel, '');
    resetSetupRestorePanel();
    await enterUnlockedState(privateKey);
    showToast('已恢复密库并解锁', 'sage');
  }).catch((error: unknown) => {
    if (error instanceof InvalidPasswordError) {
      setInlineError(setupRestoreError, '备份主密码错误，请重试');
      setupRestorePasswordInput.select();
    } else if (error instanceof InvalidBackupError) {
      setInlineError(setupRestoreError, '备份文件格式无效或已损坏');
    } else {
      setInlineError(setupRestoreError, error instanceof Error ? error.message : '恢复密库失败，请重试');
    }
  }).finally(() => {
    localMetaMutationDepth = Math.max(0, localMetaMutationDepth - 1);
    setupRestoreSubmitBtn.disabled = false;
    setupRestoreCancelBtn.disabled = false;
  });
});

// View 2: Locked Quick-Drop
const syncLockedTagsPreview = () => {
  renderTagPreview(lockedTagsPreview, lockedTagsInput.value, (tag) => {
    removeTagFromInput(lockedTagsInput, tag);
    syncLockedTagsPreview();
    lockedTagsInput.focus();
  });
  if (lockedTagsInput.hidden) {
    lockedTagsPreview.hidden = true;
  }
};

lockedDropModeToggle.addEventListener('click', () => {
  lockedManualMode = !lockedManualMode;
  setInlineError(lockedDropError, null);
  if (lockedManualMode && activeTab) {
    if (!lockedManualUrl.value.trim()) {
      lockedManualUrl.value = activeTab.url;
    }
    if (!lockedManualTitle.value.trim()) {
      lockedManualTitle.value = activeTab.title.trim();
    }
  }
  renderLockedDropTarget();
  if (lockedManualMode) {
    lockedManualUrl.focus();
  }
});

lockedNoteToggle.addEventListener('click', () => {
  const show = lockedTagsInput.hidden;
  lockedTagsInput.hidden = !show;
  lockedNoteInput.hidden = !show;
  lockedNoteToggle.textContent = show ? '− 收起标签 / 备注' : '+ 标签 / 备注';
  if (show) {
    syncLockedTagsPreview();
    lockedTagsInput.focus();
  } else {
    lockedTagsPreview.hidden = true;
  }
});

lockedPopoutBtn.addEventListener('click', () => {
  popoutToWindow();
});

lockedTagsInput.addEventListener('input', (event) => {
  if (isImeEvent(event as InputEvent)) return;
  syncLockedTagsPreview();
});
lockedTagsInput.addEventListener('compositionend', syncLockedTagsPreview);
lockedTagsInput.addEventListener('keydown', (event) => {
  if (isImeEvent(event) && event.key === 'Enter') event.preventDefault();
});

function submitLockedDrop(shouldCloseTab: boolean): void {
  setInlineError(lockedDropError, null);

  const useManual = !activeTab || lockedManualMode;
  let url: string | null = null;
  let title = '';
  const tabIdToClose = !useManual && shouldCloseTab ? activeTab?.tabId : undefined;

  if (useManual) {
    url = normalizeManualUrl(lockedManualUrl.value);
    if (!url) {
      setInlineError(lockedDropError, '请输入有效的 http(s) 网址');
      lockedManualUrl.focus();
      return;
    }
    title = lockedManualTitle.value.trim() || deriveFallbackTitle(url);
  } else if (activeTab) {
    url = activeTab.url;
    title = activeTab.title.trim() || deriveFallbackTitle(activeTab.url);
  }

  if (!url) {
    setInlineError(lockedDropError, '未获取到可收藏的网址');
    return;
  }

  const tags = normalizeTags(lockedTagsInput.value);
  const note = lockedNoteInput.value.trim() || undefined;
  lockedDropSubmit.disabled = true;
  lockedDropCloseBtn.disabled = true;

  void vault.sealBookmark({ url, title, note, tags }).then(async () => {
    entryCount += 1;
    updateLockedHeader();
    lockedTagsInput.value = '';
    lockedTagsInput.hidden = true;
    lockedTagsPreview.replaceChildren();
    lockedTagsPreview.hidden = true;
    lockedNoteInput.value = '';
    lockedNoteInput.hidden = true;
    lockedNoteToggle.textContent = '+ 标签 / 备注';
    if (useManual) {
      lockedManualUrl.value = '';
      lockedManualTitle.value = '';
    }

    if (tabIdToClose !== undefined) {
      await closeTab(tabIdToClose).catch(() => {});
      await refreshActiveTab(IS_WINDOW_MODE);
      renderLockedDropTarget();
    }

    lockedDropConfirmText.textContent = tabIdToClose !== undefined ? '已加密存入并关闭标签页' : '已加密存入';
    lockedDropConfirm.hidden = false;
    if (lockedConfirmTimer !== null) window.clearTimeout(lockedConfirmTimer);
    lockedConfirmTimer = window.setTimeout(() => {
      lockedDropConfirm.hidden = true;
      lockedConfirmTimer = null;
    }, 2600);
  }).catch((error: unknown) => {
    setInlineError(lockedDropError, error instanceof Error ? error.message : '写入失败，请重试');
  }).finally(() => {
    lockedDropSubmit.disabled = false;
    lockedDropCloseBtn.disabled = false;
  });
}

lockedDropForm.addEventListener('submit', (event) => {
  event.preventDefault();
  submitLockedDrop(false);
});

lockedDropCloseBtn.addEventListener('click', () => {
  submitLockedDrop(true);
});

// View 2: Unlock
unlockPasswordInput.addEventListener('input', () => {
  setInlineError(unlockError, null);
});

unlockForm.addEventListener('submit', (event) => {
  event.preventDefault();
  const password = unlockPasswordInput.value;
  if (!password) {
    setInlineError(unlockError, '请输入主密码');
    unlockPasswordInput.focus();
    return;
  }

  unlockSubmitBtn.disabled = true;
  setInlineError(unlockError, null);

  void vault.unlock(password).then(async (privateKey) => {
    await releasePasswordSecureInput(unlockPasswordInput);
    await enterUnlockedState(privateKey);
  }).catch((error: unknown) => {
    if (error instanceof InvalidPasswordError) {
      setInlineError(unlockError, '主密码错误，请重试');
    } else {
      setInlineError(unlockError, error instanceof Error ? error.message : '解锁失败，请重试');
    }
    unlockPasswordInput.select();
  }).finally(() => {
    unlockSubmitBtn.disabled = false;
  });
});

// View 3: Unlocked Inbox
const applySearchInput = () => {
  searchQuery = inboxSearchInput.value;
  inboxSearchClearBtn.hidden = inboxSearchInput.value.length === 0;
  touchSessionThrottled();
  renderBookmarks();
};
inboxSearchInput.addEventListener('input', (event) => {
  if (isImeEvent(event as InputEvent)) return;
  applySearchInput();
});
inboxSearchInput.addEventListener('compositionend', applySearchInput);

inboxSearchClearBtn.addEventListener('click', () => {
  searchQuery = '';
  inboxSearchInput.value = '';
  inboxSearchClearBtn.hidden = true;
  touchSessionThrottled();
  renderBookmarks();
  inboxSearchInput.focus();
});

inboxClearSearchBtn.addEventListener('click', () => {
  searchQuery = '';
  selectedTag = null;
  inboxSearchInput.value = '';
  inboxSearchClearBtn.hidden = true;
  renderBookmarks();
  inboxSearchInput.focus();
});

inboxEmptySealBtn.addEventListener('click', () => {
  touchSessionThrottled();
  if (inboxDropDrawer.hidden) {
    void toggleInboxDropDrawer();
  } else {
    inboxDropSubmit.focus();
  }
});

tagFilterBar.addEventListener('wheel', (event) => {
  if (Math.abs(event.deltaY) > Math.abs(event.deltaX) && tagFilterBar.scrollWidth > tagFilterBar.clientWidth) {
    tagFilterBar.scrollLeft += event.deltaY;
    event.preventDefault();
  }
}, { passive: false });

tagFilterBar.addEventListener('scroll', updateTagFilterFade, { passive: true });
window.addEventListener('resize', updateTagFilterFade);

inboxTagsInput.addEventListener('input', (event) => {
  if (isImeEvent(event as InputEvent)) return;
  syncInboxTagsUi();
});
inboxTagsInput.addEventListener('compositionend', syncInboxTagsUi);
inboxTagsInput.addEventListener('keydown', (event) => {
  if (isImeEvent(event) && event.key === 'Enter') event.preventDefault();
});

inboxManualUrl.addEventListener('input', () => {
  setInlineError(inboxDropError, null);
  updateInboxDupHint();
});

inboxPopoutBtn.addEventListener('click', () => {
  touchSessionThrottled();
  popoutToWindow();
});

inboxQuickSealToggle.addEventListener('click', () => {
  touchSessionThrottled();
  void toggleInboxDropDrawer();
});

inboxDropModeToggle.addEventListener('click', () => {
  inboxManualMode = !inboxManualMode;
  setInlineError(inboxDropError, null);
  if (inboxManualMode && activeTab) {
    if (!inboxManualUrl.value.trim()) {
      inboxManualUrl.value = activeTab.url;
    }
    if (!inboxManualTitle.value.trim()) {
      inboxManualTitle.value = activeTab.title.trim();
    }
  }
  renderInboxDropTarget();
  if (inboxManualMode) {
    inboxManualUrl.focus();
  }
});

function submitInboxDrop(shouldCloseTab: boolean): void {
  setInlineError(inboxDropError, null);
  touchSessionThrottled();

  const useManual = !activeTab || inboxManualMode;
  let url: string | null = null;
  let title = '';
  const tabIdToClose = !useManual && shouldCloseTab ? activeTab?.tabId : undefined;

  if (useManual) {
    url = normalizeManualUrl(inboxManualUrl.value);
    if (!url) {
      setInlineError(inboxDropError, '请输入有效的 http(s) 网址');
      inboxManualUrl.focus();
      return;
    }
    title = inboxManualTitle.value.trim() || deriveFallbackTitle(url);
  } else if (activeTab) {
    url = activeTab.url;
    title = activeTab.title.trim() || deriveFallbackTitle(activeTab.url);
  }

  if (!url) {
    setInlineError(inboxDropError, '未获取到可收藏的网址');
    return;
  }

  const tags = normalizeTags(inboxTagsInput.value);
  const note = inboxNoteInput.value.trim() || undefined;
  inboxDropSubmit.disabled = true;
  inboxDropCloseBtn.disabled = true;

  void vault.sealBookmark({ url, title, note, tags }).then(async () => {
    if (tabIdToClose !== undefined) {
      await closeTab(tabIdToClose).catch(() => {});
    }
    if (currentPrivateKey) {
      await loadUnlockedBookmarks(currentPrivateKey);
    }
    closeInboxDropDrawer();
    showToast(tabIdToClose !== undefined ? '已加密存入并关闭标签页' : '已加密存入', 'sage');
  }).catch((error: unknown) => {
    setInlineError(inboxDropError, error instanceof Error ? error.message : '存入失败，请重试');
  }).finally(() => {
    inboxDropSubmit.disabled = false;
    inboxDropCloseBtn.disabled = false;
  });
}

inboxDropForm.addEventListener('submit', (event) => {
  event.preventDefault();
  submitInboxDrop(false);
});

inboxDropCloseBtn.addEventListener('click', () => {
  submitInboxDrop(true);
});

inboxSettingsBtn.addEventListener('click', () => {
  if (!currentPrivateKey) return;
  touchSessionThrottled();
  closeInboxDropDrawer();
  clearDeleteConfirm();
  editingBookmarkId = null;
  setView('settings');
});

inboxLockBtn.addEventListener('click', () => {
  void handleLock(false);
});

inboxListWrap.addEventListener('scroll', () => {
  touchSessionThrottled();
}, { passive: true });

// Cancel delete confirmation when clicking outside action buttons
document.addEventListener('click', (event) => {
  if (!confirmingDeleteId) return;
  const target = event.target as HTMLElement | null;
  if (!target?.closest('.bookmark-actions')) {
    clearDeleteConfirm();
    renderBookmarks();
  }
});

// Global keyboard flow
document.addEventListener('keydown', (event) => {
  if (isImeEvent(event)) return;

  // Cmd/Ctrl+L locks immediately when unlocked
  if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === 'l') {
    if (currentPrivateKey && (currentView === 'unlocked' || currentView === 'settings')) {
      event.preventDefault();
      void handleLock(false);
    }
    return;
  }

  // '/' focuses search in unlocked view when not already editing an input
  if (
    event.key === '/'
    && currentView === 'unlocked'
    && !event.metaKey
    && !event.ctrlKey
    && !event.altKey
    && !isEditableElement(document.activeElement)
  ) {
    event.preventDefault();
    inboxSearchInput.focus();
    inboxSearchInput.select();
    return;
  }

  // ArrowDown / ArrowUp navigates across .bookmark-open items in unlocked view
  if (
    (event.key === 'ArrowDown' || event.key === 'ArrowUp')
    && currentView === 'unlocked'
    && editingBookmarkId === null
    && inboxDropDrawer.hidden
  ) {
    const active = document.activeElement;
    const isSearchFocused = active === inboxSearchInput;
    const activeRow = active instanceof HTMLElement ? active.closest<HTMLLIElement>('.bookmark-item') : null;
    if (isSearchFocused || (activeRow && !isEditableElement(active))) {
      const openButtons = Array.from(bookmarkListEl.querySelectorAll<HTMLButtonElement>('.bookmark-open'));
      if (openButtons.length > 0) {
        if (isSearchFocused && event.key === 'ArrowDown') {
          event.preventDefault();
          openButtons[0].focus();
          return;
        }
        if (activeRow) {
          const currentOpen = activeRow.querySelector<HTMLButtonElement>('.bookmark-open');
          const idx = currentOpen ? openButtons.indexOf(currentOpen) : -1;
          if (idx !== -1) {
            event.preventDefault();
            if (event.key === 'ArrowDown') {
              const next = openButtons[Math.min(idx + 1, openButtons.length - 1)];
              next.focus();
            } else if (idx === 0) {
              inboxSearchInput.focus();
            } else {
              openButtons[idx - 1].focus();
            }
            return;
          }
        }
      }
    }
  }

  // Progressive Esc handling
  if (event.key === 'Escape') {
    if (currentView === 'unlocked') {
      if (editingBookmarkId !== null) {
        event.preventDefault();
        const closedId = editingBookmarkId;
        editingBookmarkId = null;
        renderBookmarks();
        focusBookmarkRowControl(closedId, '[data-action="edit"]');
      } else if (confirmingDeleteId) {
        event.preventDefault();
        const prevId = confirmingDeleteId;
        clearDeleteConfirm();
        renderBookmarks();
        focusBookmarkRowControl(prevId, '.bookmark-open');
      } else if (!inboxDropDrawer.hidden) {
        event.preventDefault();
        closeInboxDropDrawer();
        inboxQuickSealToggle.focus();
      } else if (searchQuery.length > 0 || inboxSearchInput.value.length > 0) {
        event.preventDefault();
        searchQuery = '';
        inboxSearchInput.value = '';
        inboxSearchClearBtn.hidden = true;
        renderBookmarks();
        inboxSearchInput.focus();
      } else if (selectedTag !== null) {
        event.preventDefault();
        selectedTag = null;
        renderBookmarks();
        inboxSearchInput.focus();
      }
    } else if (currentView === 'settings') {
      if (!backupImportPanel.hidden) {
        event.preventDefault();
        resetImportPanel();
        backupImportBtn.focus();
      } else if (wipeConfirmArmed) {
        event.preventDefault();
        resetWipeConfirm();
        wipeVaultBtn.focus();
      } else if (changePwDetails.open) {
        event.preventDefault();
        changePwDetails.open = false;
        changePwDetails.querySelector<HTMLElement>('summary')?.focus();
      } else {
        event.preventDefault();
        touchSessionThrottled();
        resetImportPanel();
        resetWipeConfirm();
        setView('unlocked');
      }
    } else if (currentView === 'setup' && !setupRestorePanel.hidden) {
      event.preventDefault();
      resetSetupRestorePanel();
      setupPasswordInput.focus();
    }
  }
});

// View 4: Settings & Backup
settingsBackBtn.addEventListener('click', () => {
  touchSessionThrottled();
  resetImportPanel();
  resetWipeConfirm();
  setView('unlocked');
});

autolockGroup.addEventListener('click', (event) => {
  const target = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>('[data-autolock]');
  if (!target || !currentPrivateKey) return;
  const mode = target.dataset.autolock;
  if (!isAutoLockMode(mode) || mode === currentSettings.autoLock) return;

  const key = currentPrivateKey;
  void vault.updateSettings({ autoLock: mode }, key).then(async (updated) => {
    currentSettings = updated;
    syncSettingsUI();
    armInPopupAutoLock(autoLockToMs(updated.autoLock));
    await syncAutoLockAlarm(updated, true);
    showToast('自动锁定设置已更新', 'sage');
  }).catch(() => {
    showToast('保存设置失败', 'danger');
  });
});

openmodeGroup.addEventListener('click', (event) => {
  const target = (event.target as HTMLElement | null)?.closest<HTMLButtonElement>('[data-openmode]');
  if (!target || !currentPrivateKey || isSessionExpiredLocally()) return;
  const mode = target.dataset.openmode;
  if (!isOpenMode(mode) || mode === currentSettings.openMode) return;

  touchSessionThrottled();
  const key = currentPrivateKey;
  void vault.updateSettings({ openMode: mode }, key).then(async (updated) => {
    currentSettings = updated;
    syncSettingsUI();
    await syncOpenMode(updated.openMode);
    showToast('打开方式已更新，下次点击图标生效', 'sage');
  }).catch(() => {
    showToast('保存设置失败', 'danger');
  });
});

backupExportBtn.addEventListener('click', () => {
  if (!currentPrivateKey) return;
  touchSessionThrottled();
  setInlineError(backupError, null);
  backupExportBtn.disabled = true;

  void vault.exportBackup(currentPrivateKey).then(async (backup) => {
    const json = JSON.stringify(backup, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = `sealmark-backup-${formatDateCompact(new Date())}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    currentSettings = await vault.getSettings();
    syncSettingsUI();
    showToast('加密备份已导出', 'sage');
  }).catch(() => {
    setInlineError(backupError, '导出备份失败，请重试');
  }).finally(() => {
    backupExportBtn.disabled = false;
  });
});

backupImportBtn.addEventListener('click', () => {
  if (!currentPrivateKey || isSessionExpiredLocally()) return;
  touchSessionThrottled();
  setInlineError(backupError, null);
  // Firefox closes toolbar popups when OS file dialogs open (Mozilla bug 1292701).
  if (isFirefoxRuntime() && !IS_TAB_MODE && !IS_WINDOW_MODE) {
    const tabUrl = getExtensionUrl('popup.html?tab=1&view=settings');
    if (tabUrl) {
      void openNewTab(tabUrl);
      window.close();
      return;
    }
  }
  backupFileInput.value = '';
  backupFileInput.click();
});

backupFileInput.addEventListener('change', () => {
  const file = backupFileInput.files?.[0];
  if (!file) return;

  setInlineError(backupError, null);
  resetImportPanel();

  void file.text().then((rawText) => vault.inspectBackup(rawText)).then((result) => {
    pendingBackup = result;
    importSummaryCount.textContent = `检测到 ${result.entryCount} 条加密书签`;
    importSummaryKey.textContent = result.sameKey
      ? '与当前密库使用同一密钥，可直接合并导入'
      : '来自不同密钥的密库，合并导入需输入该备份的主密码';
    importPasswordWrap.hidden = result.sameKey;
    backupImportPanel.hidden = false;
    if (!result.sameKey) {
      importBackupPassword.focus();
    }
  }).catch((error: unknown) => {
    if (error instanceof InvalidBackupError) {
      setInlineError(backupError, '备份文件格式无效或已损坏');
    } else {
      setInlineError(backupError, '无法读取所选备份文件');
    }
  });
});

importCancelBtn.addEventListener('click', () => {
  resetImportPanel();
});

importBackupPassword.addEventListener('input', () => {
  setInlineError(importPanelError, null);
});

importBackupPassword.addEventListener('keydown', (event) => {
  if (isImeEvent(event)) return;
  if (event.key === 'Enter') {
    event.preventDefault();
    if (replaceConfirmArmed) {
      importReplaceBtn.click();
    } else {
      importMergeBtn.click();
    }
  }
});

importMergeBtn.addEventListener('click', () => {
  if (!pendingBackup || !currentPrivateKey) return;
  touchSessionThrottled();
  setInlineError(importPanelError, null);

  let backupPassword: string | undefined;
  if (!pendingBackup.sameKey) {
    backupPassword = importBackupPassword.value;
    if (!backupPassword) {
      setInlineError(importPanelError, '请输入该备份文件的主密码以解密合并');
      importBackupPassword.focus();
      return;
    }
  }

  importMergeBtn.disabled = true;
  importReplaceBtn.disabled = true;

  void vault.importBackup(pendingBackup.backup, {
    mode: 'merge',
    currentPrivateKey,
    backupPassword,
  }).then(async (res) => {
    if (currentPrivateKey) {
      await loadUnlockedBookmarks(currentPrivateKey);
    }
    await releasePasswordSecureInput(importBackupPassword);
    resetImportPanel();
    syncSettingsUI();
    showToast(res.added > 0 ? `已合并导入 ${res.added} 条书签` : '备份中的书签均已存在', 'sage');
  }).catch((error: unknown) => {
    if (error instanceof InvalidPasswordError) {
      setInlineError(importPanelError, '备份主密码错误，请重试');
      importBackupPassword.select();
    } else {
      setInlineError(importPanelError, error instanceof Error ? error.message : '合并导入失败');
    }
  }).finally(() => {
    importMergeBtn.disabled = false;
    importReplaceBtn.disabled = false;
  });
});

importReplaceBtn.addEventListener('click', () => {
  if (!pendingBackup || isSessionExpiredLocally()) return;
  touchSessionThrottled();
  setInlineError(importPanelError, null);

  if (!replaceConfirmArmed) {
    replaceConfirmArmed = true;
    importPasswordWrap.hidden = false;
    importReplaceWarn.hidden = false;
    importReplaceBtn.textContent = '确认替换密库';
    importReplaceBtn.className = 'btn btn-danger-solid btn-sm';
    if (!importBackupPassword.value) importBackupPassword.focus();
    return;
  }

  const backupPassword = importBackupPassword.value;
  if (!backupPassword) {
    setInlineError(importPanelError, '请输入该备份文件的主密码以校验完整性');
    importBackupPassword.focus();
    return;
  }

  importMergeBtn.disabled = true;
  importReplaceBtn.disabled = true;
  localMetaMutationDepth += 1;

  void vault.importBackup(pendingBackup.backup, {
    mode: 'replace',
    backupPassword,
    unlockAfter: true,
  }).then(async (res) => {
    const privateKey = res.privateKey!;
    await releasePasswordSecureInput(importBackupPassword);
    resetImportPanel();
    await enterUnlockedState(privateKey, 'unlocked');
    showToast('已替换当前密库并解锁', 'sage');
  }).catch((error: unknown) => {
    if (error instanceof InvalidPasswordError) {
      setInlineError(importPanelError, '备份主密码错误，已取消替换');
      importBackupPassword.select();
    } else if (error instanceof InvalidBackupError) {
      setInlineError(importPanelError, '备份数据完整性校验失败，已取消替换');
    } else {
      setInlineError(importPanelError, error instanceof Error ? error.message : '替换导入失败');
    }
  }).finally(() => {
    localMetaMutationDepth = Math.max(0, localMetaMutationDepth - 1);
    importMergeBtn.disabled = false;
    importReplaceBtn.disabled = false;
  });
});

// Change master password
changePwNew.addEventListener('input', () => {
  updateStrengthMeter(changePwStrengthMeter, changePwStrengthLabel, changePwNew.value);
  setInlineError(changePwError, null);
});

changePwCurrent.addEventListener('input', () => setInlineError(changePwError, null));
changePwConfirm.addEventListener('input', () => setInlineError(changePwError, null));

changePwForm.addEventListener('submit', (event) => {
  event.preventDefault();
  touchSessionThrottled();
  setInlineError(changePwError, null);

  const currentPw = changePwCurrent.value;
  const newPw = changePwNew.value;
  const confirmPw = changePwConfirm.value;

  if (!currentPw) {
    setInlineError(changePwError, '请输入当前主密码');
    changePwCurrent.focus();
    return;
  }
  if (newPw.length < 4) {
    setInlineError(changePwError, '新主密码至少需要 4 位字符');
    changePwNew.focus();
    return;
  }
  if (newPw !== confirmPw) {
    setInlineError(changePwError, '两次输入的新密码不一致');
    changePwConfirm.focus();
    return;
  }

  changePwSubmitBtn.disabled = true;
  localMetaMutationDepth += 1;

  void vault.changePassword(currentPw, newPw).then(async (privateKey) => {
    currentPrivateKey = privateKey;
    await refreshMetaSnapshot();
    await syncAutoLockAlarm(currentSettings, true);
    await releasePasswordSecureInput(changePwCurrent, changePwNew, changePwConfirm);
    updateStrengthMeter(changePwStrengthMeter, changePwStrengthLabel, '');
    changePwDetails.open = false;
    showToast('主密码已更新', 'sage');
  }).catch((error: unknown) => {
    if (error instanceof InvalidPasswordError) {
      setInlineError(changePwError, '当前主密码错误');
      changePwCurrent.select();
    } else {
      setInlineError(changePwError, error instanceof Error ? error.message : '修改密码失败');
    }
  }).finally(() => {
    localMetaMutationDepth = Math.max(0, localMetaMutationDepth - 1);
    changePwSubmitBtn.disabled = false;
  });
});

// Danger zone: Wipe vault (two-step inline confirmation)
wipeVaultBtn.addEventListener('click', () => {
  touchSessionThrottled();

  if (!wipeConfirmArmed) {
    wipeConfirmArmed = true;
    wipeVaultBtn.textContent = '再次点击确认永久清空';
    wipeVaultBtn.className = 'btn btn-danger-solid btn-sm';
    wipeCancelBtn.hidden = false;
    if (wipeResetTimer !== null) window.clearTimeout(wipeResetTimer);
    wipeResetTimer = window.setTimeout(() => {
      resetWipeConfirm();
    }, 6000);
    return;
  }

  wipeVaultBtn.disabled = true;
  localMetaMutationDepth += 1;
  void vault.wipeVault().then(async () => {
    authRevision += 1;
    clearInPopupAutoLock();
    currentPrivateKey = null;
    currentPublicKeySpki = null;
    currentMetaUpdatedAt = null;
    bookmarks = [];
    entryCount = 0;
    searchQuery = '';
    selectedTag = null;
    editingBookmarkId = null;
    inboxSearchInput.value = '';
    currentSettings = { ...DEFAULT_SETTINGS };
    purgeSensitiveDom();
    resetImportPanel();
    resetWipeConfirm();
    resetSetupRestorePanel();
    await syncAutoLockAlarm(currentSettings, false);
    await syncOpenMode(currentSettings.openMode).catch(() => {});

    setupPasswordInput.value = '';
    setupConfirmInput.value = '';
    updateStrengthMeter(setupStrengthMeter, setupStrengthLabel, '');
    setInlineError(setupError, null);
    setView('setup');
    showToast('密库已清空');
  }).catch(() => {
    showToast('清空密库失败，请重试', 'danger');
  }).finally(() => {
    localMetaMutationDepth = Math.max(0, localMetaMutationDepth - 1);
    wipeVaultBtn.disabled = false;
  });
});

wipeCancelBtn.addEventListener('click', () => {
  resetWipeConfirm();
});

// --- Multi-window sync & live active-tab listeners ---

onSessionCleared(() => {
  if (currentPrivateKey && currentSettings.autoLock !== 'on-close') {
    void handleLock(true);
  }
});

onVaultStorageChanged((changedKeys) => {
  const metaChanged = changedKeys.includes(STORAGE_KEYS.META);
  const entriesChanged = changedKeys.includes(STORAGE_KEYS.ENTRIES);
  const settingsChanged = changedKeys.includes(STORAGE_KEYS.SETTINGS);

  if (metaChanged) {
    if (localMetaMutationDepth > 0) return;
    void Promise.all([vault.getStatus(), vault.getMeta()]).then(async ([status, meta]) => {
      if (localMetaMutationDepth > 0) return;
      if (!status.initialized || !meta) {
        if (currentView !== 'setup') {
          authRevision += 1;
          clearInPopupAutoLock();
          currentPrivateKey = null;
          currentPublicKeySpki = null;
          currentMetaUpdatedAt = null;
          bookmarks = [];
          entryCount = 0;
          searchQuery = '';
          selectedTag = null;
          editingBookmarkId = null;
          inboxSearchInput.value = '';
          currentSettings = status.settings;
          purgeSensitiveDom();
          resetImportPanel();
          resetWipeConfirm();
          resetSetupRestorePanel();
          setView('setup');
        }
        return;
      }

      if (currentView === 'setup') {
        entryCount = status.entryCount;
        currentSettings = status.settings;
        currentPublicKeySpki = meta.publicKeySpki;
        currentMetaUpdatedAt = meta.updatedAt;
        const restoredKey = await vault.restoreSession();
        if (restoredKey) {
          await enterUnlockedState(restoredKey);
        } else {
          setView('locked');
        }
        return;
      }

      if (
        currentPrivateKey
        && (meta.publicKeySpki !== currentPublicKeySpki || meta.updatedAt !== currentMetaUpdatedAt)
      ) {
        await handleLock(false);
      }
    }).catch(() => {});
    return;
  }

  if (entriesChanged) {
    if (currentPrivateKey) {
      const key = currentPrivateKey;
      void loadUnlockedBookmarks(key, authRevision).catch(() => {});
    } else if (currentView === 'locked') {
      void vault.getStatus().then((status) => {
        if (currentView !== 'locked') return;
        entryCount = status.entryCount;
        currentSettings = status.settings;
        updateLockedHeader();
      }).catch(() => {});
    }
  }

  if (settingsChanged) {
    void vault.getSettings().then((settings) => {
      currentSettings = settings;
      updateBackupFreshnessUI();
      if (currentView === 'settings') {
        syncSettingsUI();
      }
    }).catch(() => {});
  }
});

onRefreshActiveTab(() => {
  void refreshActiveTab(IS_WINDOW_MODE).then(() => {
    if (currentView === 'locked') {
      renderLockedDropTarget();
    } else if (currentView === 'unlocked' && !inboxDropDrawer.hidden) {
      renderInboxDropTarget();
    }
  });
});

if (IS_WINDOW_MODE) {
  window.addEventListener('focus', () => {
    if (currentView === 'locked') {
      const hasDraft = lockedTagsInput.value.trim().length > 0 || lockedNoteInput.value.trim().length > 0;
      if (!lockedManualMode && !hasDraft) {
        void refreshActiveTab(true).then(() => renderLockedDropTarget());
      }
    } else if (currentView === 'unlocked' && !inboxDropDrawer.hidden) {
      const hasDraft = inboxTagsInput.value.trim().length > 0 || inboxNoteInput.value.trim().length > 0;
      if (!inboxManualMode && !hasDraft) {
        void refreshActiveTab(true).then(() => {
          renderInboxDropTarget();
        });
      }
    }
  });
}

// --- Bootstrap ---

async function bootstrap(): Promise<void> {
  if (IS_WINDOW_MODE) {
    document.documentElement.classList.add('is-window');
    document.body.classList.add('is-window');
    lockedPopoutBtn.hidden = true;
    inboxPopoutBtn.hidden = true;
  } else if (IS_TAB_MODE) {
    document.documentElement.classList.add('is-tab');
    document.body.classList.add('is-tab');
    lockedPopoutBtn.hidden = true;
    inboxPopoutBtn.hidden = true;
  }

  if (!localStorageArea) {
    showToast('未检测到浏览器扩展存储环境', 'danger');
    return;
  }

  currentWindowIncognito = await getCurrentWindowIncognito().catch(() => false);

  const [status] = await Promise.all([
    vault.getStatus(),
    refreshMetaSnapshot(),
    refreshActiveTab(),
  ]);

  currentSettings = status.settings;
  entryCount = status.entryCount;

  if (!status.initialized) {
    setView('setup');
    if (INITIAL_ACTION_PARAM === 'restore') {
      setupRestorePrompt.hidden = false;
      setupRestoreBtn.classList.add('is-highlighted');
      setupRestoreBtn.focus();
    }
    return;
  }

  const restoredKey = await vault.restoreSession();
  if (restoredKey) {
    await enterUnlockedState(restoredKey, INITIAL_VIEW_PARAM === 'settings' ? 'settings' : 'unlocked');
    return;
  }

  setView('locked');
}

void bootstrap();
