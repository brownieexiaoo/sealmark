import { copyFile, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import { generateIcons } from './icons.mjs';
import { createManifest } from './manifest.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const [target, ...extraArgs] = process.argv.slice(2);
if (extraArgs.length > 0 || (target !== undefined && target !== 'chrome' && target !== 'firefox')) {
  console.error('Usage: node scripts/build.mjs [chrome|firefox]');
  process.exitCode = 1;
} else {
  for (const browser of target === undefined ? ['chrome', 'firefox'] : [target]) {
    const outDir = join(root, 'dist', browser);
    await mkdir(outDir, { recursive: true });
    await esbuild.build({
      absWorkingDir: root,
      entryPoints: {
        background: 'src/background/index.ts',
        popup: 'src/popup/main.ts',
      },
      outdir: outDir,
      bundle: true,
      format: 'esm',
      target: ['chrome115', 'firefox115'],
      sourcemap: false,
    });
    await Promise.all([
      copyFile(join(root, 'src/popup/index.html'), join(outDir, 'popup.html')),
      copyFile(join(root, 'src/popup/styles.css'), join(outDir, 'styles.css')),
      generateIcons(join(outDir, 'icons')),
      writeFile(join(outDir, 'manifest.json'), `${JSON.stringify(createManifest(browser), null, 2)}\n`),
    ]);
  }
}
