# SealMark

中文 | [English](./README.en.md)

SealMark 是一款面向 Chrome 与 Firefox / Zen 的本地加密私密收藏夹扩展。设置主密码后，锁定时即可通过公钥免密加密收藏当前标签页；查看、编辑、删除或导出收藏则需要输入主密码解锁。

## 核心特性

- **公钥免密写入**：锁定状态下无需输入密码，直接通过快捷键或右键菜单将当前页面加密写入本地保险库。
- **双模式交互**：支持工具栏下拉弹窗与独立悬浮小窗两种视图，按需切换。
- **加密标签与完整行内编辑**：解锁后支持对标题、标签和备注进行行内编辑与检索，所有字段均在密文内保存。
- **隐私窗口打开与一键收藏并关闭**：支持在无痕/隐私窗口中直接打开收藏链接，也支持将当前标签页加密收藏并自动关闭。
- **加密 JSON 备份与合并**：支持导出纯密文 JSON 备份，可在初始化界面直接恢复，或导入已有保险库进行同密钥/跨密钥合并。
- **灵活自动锁定**：支持基于纯内存 `storage.session` 的定时自动锁定，也支持关闭弹窗即锁定（`on-close`）与随时手动锁定。

## 快捷键

| 快捷键 | 作用 |
| --- | --- |
| `Alt+Shift+S` | 全局快捷键：免密加密收藏当前标签页 |
| `/` | 在已解锁列表中快速聚焦搜索框 |
| `↑` / `↓` | 在收藏列表中上下移动选中项 |
| `Cmd+L` / `Ctrl+L` | 立即锁定保险库 |

## 加密模型

- **主密钥派生**：使用 `PBKDF2-SHA256`（600,000 次迭代 + 16 字节随机盐）从主密码派生 256 位 `AES-GCM` 密钥加密密钥（KEK），用于加密保存 `RSA-OAEP-2048`（`SHA-256`）私钥。
- **单条独立加密**：每条收藏生成独立的 256 位 `AES-256-GCM` 数据密钥（DEK）与 12 字节随机 IV，加密包含 URL、标题、标签、备注和时间戳在内的完整负载，再用 RSA 公钥封装该 DEK。
- **零明文元数据**：本地存储中不保留任何明文 URL、标题、标签、备注或收藏时间；解锁后的私钥仅存于纯内存会话或随窗口关闭销毁。

完整的威胁模型与安全边界见 [SECURITY.md](./SECURITY.md)。

## 下载发布包

前往 [GitHub Releases](https://github.com/brownieexiaoo/sealmark/releases) 下载最新预构建安装包：

- **Chrome**：下载 `sealmark-chrome-v*.zip`，解压后在 `chrome://extensions` 中加载。
- **Firefox / Zen**：下载 `sealmark-firefox-v*.xpi`，在 `about:addons` 中从文件安装。

## 加载与安装

### Chrome

1. 解压 `sealmark-chrome-v*.zip`（或本地构建后使用 `dist/chrome` 目录）。
2. 打开 `chrome://extensions`，开启右上角「开发者模式」。
3. 点击「加载已解压的扩展程序」，选择解压后的目录（或 `dist/chrome`）。

### Firefox / Zen（`.xpi` 持久安装与保留数据升级）

1. 从 [GitHub Releases](https://github.com/brownieexiaoo/sealmark/releases) 下载 `sealmark-firefox-v*.xpi`（或本地运行 `pnpm package` 生成）。
2. 在支持安装未签名 `.xpi` 的版本（如 Zen、Firefox Developer Edition / Nightly，且在 `about:config` 中将 `xpinstall.signatures.required` 设为 `false`）中，打开 `about:addons`，点击右上角齿轮图标选择「从文件安装附加组件」，选中 `.xpi` 文件。
3. **保留数据升级**：SealMark 在 Manifest 中固定了扩展 ID（`sealmark@local.extension`）。升级到新版本时，直接通过「从文件安装附加组件」覆盖安装新版 `.xpi` 即可保留 `storage.local` 中的已有加密数据，**切勿先卸载旧版本**。升级前建议先导出一份加密 JSON 备份。

### Firefox / Zen（临时加载，适合开发调试）

1. 打开 `about:debugging#/runtime/this-firefox`。
2. 点击「临时载入附加组件」，选择 `dist/firefox/manifest.json`。
3. 临时加载的扩展在浏览器重启后会卸载，需重新载入。

## 构建、测试与打包

需要 Node.js >= 20 与 pnpm，在 `sealmark/` 目录运行：

```sh
pnpm install   # 安装开发依赖（零运行时依赖）
pnpm check     # 类型检查 + 单元测试
pnpm test      # 仅运行单元测试
pnpm build     # 同时构建 Chrome 与 Firefox/Zen 产物
pnpm package   # 构建并打包为 .zip（Chrome）与 .xpi（Firefox/Zen）
```

如需单独构建某一目标，可运行 `pnpm build:chrome` 或 `pnpm build:firefox`。构建目录位于 `dist/chrome` 与 `dist/firefox`。

## 文档与协议

- 安全架构与漏洞反馈：[SECURITY.md](./SECURITY.md)
- 贡献指南与项目结构：[CONTRIBUTING.md](./CONTRIBUTING.md)
- 变更记录：[CHANGELOG.md](./CHANGELOG.md)
- 开源协议：[MIT License](./LICENSE)
