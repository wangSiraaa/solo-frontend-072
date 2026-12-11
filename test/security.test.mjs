// 关二（静态部分）：公开编译件体积预算、运维模块懒加载边界、
// 全树泄密扫描（私钥/源目录/堆栈/Node 内置）、公开屏 DOM 契约源码约束。

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBuild } from '../scripts/build.mjs';
import { runLeakScan } from '../scripts/leak-scan.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test.before(async () => {
  await runBuild(); // 保证 dist 与清单为最新（npm test 另有 pretest，这里双保险）
});

test('公开屏冷启动初始程序 <= 131000 字节，且体积构成可审计', async () => {
  const manifest = JSON.parse(await readFile(path.join(root, 'dist/build-manifest.json'), 'utf8'));
  assert.equal(manifest.budgetInitialBytes, 131000);
  assert.ok(
    manifest.initialBytes <= manifest.budgetInitialBytes,
    `初始程序 ${manifest.initialBytes} B 超过 131000 B`,
  );
  // 留出合理余量的同时确认产物确实是最小化构建。
  assert.ok(manifest.initialBytes < 100000, `初始包应远小于上限，实际 ${manifest.initialBytes}`);
  for (const f of manifest.initialAssets) {
    assert.ok(manifest.sizes[f] > 0, `初始资产缺失/为空：${f}`);
  }
  assert.ok(manifest.lazyBytes > 0);
});

test('运维诊断模块是独立懒加载产物，公开 HTML 冷启动不引用它', async () => {
  const html = await readFile(path.join(root, 'dist/public/index.html'), 'utf8');
  assert.ok(!/ops-panel/.test(html), '公开 index.html 不得直接引用运维模块');
  assert.ok(!/modulepreload/i.test(html), '不得 preload 任何模块');
  assert.match(html, /<script[^>]+src="\/app\.js"/);

  const appBundle = await readFile(path.join(root, 'dist/public/app.js'), 'utf8');
  assert.ok(appBundle.includes('./ops/ops-panel.js'), 'app 必须保留到运维 chunk 的动态说明符');
  // 动态 import 仍然存在（minify 后为 import(变量)）。
  assert.ok(/import\([A-Za-z_$][\w$]*\)/.test(appBundle), '运维模块必须经动态 import 载入');

  const opsChunk = await readFile(path.join(root, 'dist/public/ops/ops-panel.js'), 'utf8');
  // 懒加载 chunk 必须保留命名导出 mountOpsPanel（app.js 动态 import 后按名调用），
  // 且自带结构化拒码渲染能力。
  assert.ok(/mountOpsPanel/.test(opsChunk), 'ops chunk 必须导出 mountOpsPanel');
  assert.ok(opsChunk.includes('E_ISSUER_REVOKED') || opsChunk.includes('ISSUER_REVOKED'));
  assert.ok(opsChunk.includes('ops-package-table'));
  // 运维 chunk 不得包含私钥派生之外的密钥实值或源目录。
  assert.ok(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(opsChunk));
  assert.ok(!/\/workspace\//.test(opsChunk));
});

test('全代码树与公开编译件扫描：无私钥材料、无绝对源目录、无堆栈渲染、无 Node 内置', async () => {
  const report = await runLeakScan();
  assert.equal(report.ok, true, report.findings.map((f) => `${f.rule}@${f.file}:${f.line}`).join('; '));
  const rules = new Set(report.findings.map((f) => f.rule));
  assert.equal(rules.size, 0);
});

test('公开屏与闸机 UI 源码不读取/渲染错误堆栈', async () => {
  for (const rel of [
    'src/public/app.js',
    'src/public/ops/ops-panel.js',
    'src/gate/gate.js',
  ]) {
    const src = await readFile(path.join(root, rel), 'utf8');
    assert.ok(!/\b(?:err|error|e)\.stack\b/.test(src), `${rel} 不得使用 .stack`);
    assert.ok(!/\/workspace\//.test(src), `${rel} 不得硬编码源目录`);
    assert.ok(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(src), `${rel} 不得含私钥块`);
  }
});

test('工作区代码树（除依赖）中不存在私钥文件或运行时密钥缓存', async () => {
  const { readdir, stat } = await import('node:fs/promises');
  const secretLike = [];
  async function walk(dir) {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (['node_modules', '.git'].includes(ent.name)) continue;
        await walk(full);
      } else {
        const rel = path.relative(root, full).split(path.sep).join('/');
        if (/\.pem$/i.test(ent.name) || /(^|\/)(id_rsa|id_ed25519)(\.|$)/.test(rel)
          || /private.*key.*\.json$/i.test(ent.name) || rel.startsWith('.runtime/secrets')) {
          secretLike.push(rel);
        }
      }
    }
  }
  await walk(root);
  assert.deepEqual(secretLike, [], `发现私钥/密钥缓存文件：${secretLike.join(', ')}`);
  // 现场派生的同步产物目录必须被 git 忽略，且 provision 只写公开材料（无私钥）。
  const gitignore = await readFile(path.join(root, '.gitignore'), 'utf8');
  assert.match(gitignore, /^\.runtime\/$/m);
  const { existsSync } = await import('node:fs');
  if (existsSync(path.join(root, '.runtime', 'sync'))) {
    const { readdir } = await import('node:fs/promises');
    const syncEntries = await readdir(path.join(root, '.runtime', 'sync'), { recursive: true }).catch(() => []);
    assert.ok(!syncEntries.some((f) => /secret|private|\.pem/i.test(String(f))), '.runtime/sync 不得含私钥文件');
  }
});
