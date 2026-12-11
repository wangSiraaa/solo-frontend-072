// 公开编译件构建：用 esbuild 把公开屏与闸机台打成最小 ESM 产物。
//  - 公开屏冷启动入口 dist/public/app.js（内含核心库 + 公开 UI）；
//  - 运维诊断模块是独立懒加载 chunk：src/public/ops/ops-panel.js
//    由 app.js 在点击“排障”时以变量说明符动态 import，esbuild 不打包它，
//    本脚本单独把它打成 dist/public/ops/ops-panel.js；
//  - 闸机台 dist/gate/gate.js 为独立页面入口。
// 若环境没有 esbuild（例如未 npm install），回退为原样拷贝源码树，
// 静态服务器同样可以直接跑 ESM 源码。

import { mkdir, rm, cp, writeFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(root, 'dist');
const publicDist = path.join(distDir, 'public');
const gateDist = path.join(distDir, 'gate');

export async function fileSize(p) {
  const s = await stat(p);
  return s.size;
}

async function tryEsbuildBuild() {
  let esbuild;
  try {
    esbuild = await import('esbuild');
  } catch {
    return false;
  }

  await rm(distDir, { recursive: true, force: true });
  await mkdir(publicDist, { recursive: true });
  await mkdir(path.join(publicDist, 'ops'), { recursive: true });
  await mkdir(gateDist, { recursive: true });

  const common = {
    bundle: true,
    format: 'esm',
    target: ['es2020'],
    minify: true,
    sourcemap: false,
    legalComments: 'none',
    logLevel: 'warning',
  };

  await esbuild.build({
    ...common,
    entryPoints: [path.join(root, 'src/public/app.js')],
    outfile: path.join(publicDist, 'app.js'),
  });

  await esbuild.build({
    ...common,
    entryPoints: [path.join(root, 'src/public/ops/ops-panel.js')],
    outfile: path.join(publicDist, 'ops/ops-panel.js'),
  });

  await esbuild.build({
    ...common,
    entryPoints: [path.join(root, 'src/gate/gate.js')],
    outfile: path.join(gateDist, 'gate.js'),
  });

  await cp(path.join(root, 'src/public/index.html'), path.join(publicDist, 'index.html'));
  await cp(path.join(root, 'src/public/styles.css'), path.join(publicDist, 'styles.css'));
  await cp(path.join(root, 'src/gate/gate.html'), path.join(gateDist, 'gate.html'));
  await cp(path.join(root, 'src/gate/gate.css'), path.join(gateDist, 'gate.css'));

  return true;
}

async function fallbackCopy() {
  await rm(distDir, { recursive: true, force: true });
  await mkdir(publicDist, { recursive: true });
  await mkdir(gateDist, { recursive: true });
  await cp(path.join(root, 'src/public'), publicDist, { recursive: true });
  await cp(path.join(root, 'src/gate'), gateDist, { recursive: true });
  await cp(path.join(root, 'src/core'), path.join(distDir, 'core'), { recursive: true });
  return 'copy';
}

export async function runBuild() {
  const mode = (await tryEsbuildBuild()) ? 'esbuild' : await fallbackCopy();

  const initialAssets = ['index.html', 'styles.css', 'app.js'].map((f) =>
    path.join(publicDist, f),
  );
  const lazyAssets = [path.join(publicDist, 'ops/ops-panel.js')];
  const gateAssets = ['gate.html', 'gate.css', 'gate.js'].map((f) => path.join(gateDist, f));

  const sizes = {};
  for (const p of [...initialAssets, ...lazyAssets, ...gateAssets]) {
    if (existsSync(p)) sizes[path.relative(distDir, p).split(path.sep).join('/')] = await fileSize(p);
  }
  const initialBytes = initialAssets.reduce((sum, p) => (existsSync(p) ? sum + (sizes[path.relative(distDir, p).split(path.sep).join('/')] ?? 0) : sum), 0);
  const lazyBytes = lazyAssets.reduce((sum, p) => sum + (sizes[path.relative(distDir, p).split(path.sep).join('/')] ?? 0), 0);
  const manifest = {
    generatedAt: new Date().toISOString(),
    mode,
    budgetInitialBytes: 131000,
    initialBytes,
    lazyBytes,
    initialAssets: initialAssets.map((p) => path.relative(distDir, p).split(path.sep).join('/')),
    lazyAssets: lazyAssets.map((p) => path.relative(distDir, p).split(path.sep).join('/')),
    gateAssets: gateAssets.map((p) => path.relative(distDir, p).split(path.sep).join('/')),
    sizes,
  };
  await writeFile(path.join(distDir, 'build-manifest.json'), JSON.stringify(manifest, null, 2));
  return manifest;
}

// 直接运行时执行构建并打印摘要。
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const m = await runBuild();
  console.log(`[build] mode=${m.mode}`);
  for (const [f, s] of Object.entries(m.sizes)) console.log(`  ${f.padEnd(28)} ${String(s).padStart(8)} B`);
  console.log(`[build] 公开屏冷启动初始程序合计 ${m.initialBytes} B / 预算 ${m.budgetInitialBytes} B`);
  console.log(`[build] 运维懒加载模块 ${m.lazyBytes} B（点击排障才载入）`);
  if (m.initialBytes > m.budgetInitialBytes) {
    console.error('[build] 初始程序超过 131000 字节硬上限');
    process.exit(1);
  }
}
