import { readFileSync } from 'node:fs';

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

export function createManifest(target) {
  if (target !== 'chrome' && target !== 'firefox') {
    throw new Error(`Unsupported manifest target: ${target}`);
  }

  const icons = Object.fromEntries([16, 32, 48, 128].map((size) => [size, `icons/icon-${size}.png`]));
  const manifest = {
    manifest_version: 3,
    name: 'SealMark',
    version,
    description: '加密私密收藏夹：公钥免密写入，密码解锁查看',
    permissions: ['storage', 'tabs', 'activeTab', 'contextMenus', 'alarms'],
    action: {
      default_title: 'SealMark',
      default_icon: icons,
    },
    icons,
    commands: {
      'quick-seal': {
        suggested_key: { default: 'Alt+Shift+S', mac: 'Alt+Shift+S' },
        description: '免密加密收藏当前标签页',
      },
    },
  };

  if (target === 'chrome') {
    return { ...manifest, background: { service_worker: 'background.js', type: 'module' } };
  }

  return {
    ...manifest,
    background: { scripts: ['background.js'], type: 'module' },
    browser_specific_settings: {
      gecko: {
        id: 'sealmark@brownieexiaoo.github.io',
        strict_min_version: '115.0',
        data_collection_permissions: { required: ['none'] },
      },
    },
  };
}
