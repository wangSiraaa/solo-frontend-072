// 浏览器端到端三关实测（Playwright + 原生 WebCrypto）：
//  A. 公开屏冷启动不预载运维模块；篡改包/撤销包观众侧只显示安全文案，
//     无拒码/发行号/路径/堆栈；有效包顺过；点“运维排障”才懒加载诊断 chunk，
//     面板明列 ISS-909 与结构化拒码；推送 CRL v2 后 ISS-101 立即被撤、邻厅 ISS-202 仍过。
//  B. 闸机台剧本演练覆盖篡改/撤销/止闸/满员/邻厅放行/换版滞旧/流水封存与刷新恢复。
// 浏览器不可用（如容器缺系统库且无本地库路径）时整组 skip，不影响 Node 三关。

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.ECHO_E2E_PORT ?? 4179);
const BASE = `http://127.0.0.1:${PORT}`;
const LOCAL_LIB = '/tmp/chromelibs/usr/lib/aarch64-linux-gnu:/tmp/chromelibs/lib/aarch64-linux-gnu';

let serverProc = null;
let browser = null;
let browserReady = false;

async function waitForServer() {
  const deadline = Date.now() + 20000;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${BASE}/`);
      if (r.ok) return;
    } catch (e) { lastErr = e; }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`static server not ready: ${lastErr?.message ?? 'timeout'}`);
}

before(async () => {
  serverProc = spawn(process.execPath, [path.join(root, 'scripts/serve.mjs'), String(PORT)], {
    cwd: root,
    stdio: ['ignore', 'ignore', 'pipe'],
    env: process.env,
  });
  serverProc.stderr.on('data', (d) => process.stdout.write(`[serve] ${d}`));
  await waitForServer();
  try {
    browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
      env: { ...process.env, LD_LIBRARY_PATH: [process.env.LD_LIBRARY_PATH, LOCAL_LIB].filter(Boolean).join(':') },
    });
    browserReady = true;
  } catch (e) {
    console.log('[e2e] Chromium 启动失败，浏览器用例跳过：', String(e.message).split('\n')[0]);
  }
});

after(async () => {
  await browser?.close().catch(() => {});
  if (serverProc) {
    serverProc.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 300));
  }
});

async function newPage() {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (e) => pageErrors.push(String(e && e.message ? e.message : e)));
  return { context, page, pageErrors };
}

test('关二-A：公开屏冷启动零运维预载，篡改/撤销观众侧安全，有效包通过，排障懒加载并隔离信息', async (t) => {
  if (!browserReady) return t.skip('Chromium 不可用');
  const { context, page, pageErrors } = await newPage();
  const opsRequests = [];
  const allRequests = [];
  page.on('request', (req) => {
    const u = req.url();
    allRequests.push(u);
    if (u.includes('ops-panel')) opsRequests.push(u);
  });

  await page.goto(`${BASE}/`, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => {
    const b = document.getElementById('verify-btn');
    return b && !b.disabled && document.getElementById('boot-text')?.textContent.includes('离线就绪');
  }, null, { timeout: 20000 });

  // 冷启动资源图中没有运维 chunk，#ops-root 为空。
  assert.equal(opsRequests.length, 0, '冷启动不得请求 ops-panel 模块');
  assert.equal(await page.locator('#ops-root > *').count(), 0);
  const initialLoaded = await page.evaluate(() =>
    performance.getEntriesByType('resource').map((r) => r.name.split('/').pop()).filter(Boolean));
  assert.ok(!initialLoaded.some((n) => n.includes('ops-panel')));

  // 冷启动初始程序字节（本地无压缩，encodedBodySize 即线报字节）<= 131000。
  const initialBytes = await page.evaluate(() =>
    performance.getEntriesByType('resource')
      .filter((r) => /\/(app\.js|styles\.css)(\?|$)/.test(r.name))
      .reduce((s, r) => s + (r.encodedBodySize || r.transferSize || 0), 0));
  const htmlBytes = (await page.request.get(`${BASE}/`)).headers()['content-length'];
  assert.ok(initialBytes + Number(htmlBytes || 0) <= 131000, `初始程序 ${initialBytes + Number(htmlBytes)} B 超预算`);

  // 篡改包 PKG-008：观众屏只给通用文案，DOM 不出现拒码/发行号/路径/栈。
  // 注意：单字节翻转恰好落在首张票号末位（…-001→…-000），下拉反映被改后的内容，
  // 因此直接选第一项；验签在票号归属之前即拦截。
  await page.selectOption('#package-select', 'PKG-008');
  await page.selectOption('#ticket-select', { index: 0 });
  await page.click('#verify-btn');
  await page.waitForSelector('#result[data-state="bad"]', { timeout: 10000 });
  assert.equal(await page.textContent('#result-title'), '票券核验未通过');
  const publicText = await page.locator('#app').innerText();
  assert.ok(!/E_[A-Z_]{3,}/.test(publicText), '公开屏不得出现结构化拒码');
  assert.ok(!publicText.includes('ISS-909'), '公开屏不得出现失效发行号');
  assert.ok(!/\/workspace|\/home\/|file:\/\/\//.test(publicText), '公开屏不得出现源目录');
  assert.ok(!/\bat\s+[A-Za-z_$][\w$.]*\s*\(/.test(publicText), '公开屏不得出现调试栈帧');

  // 撤销包 PKG-006 同样观众侧通用拦截。
  await page.selectOption('#package-select', 'PKG-006');
  await page.selectOption('#ticket-select', { index: 0 });
  await page.click('#verify-btn');
  await page.waitForFunction(() => document.getElementById('result-title')?.textContent === '票券核验未通过', null, { timeout: 10000 });
  assert.ok(!(await page.locator('#app').innerText()).includes('ISS-909'));

  // 有效主厅包 PKG-001 顺过，展示场次/票号/座位。
  await page.selectOption('#package-select', 'PKG-001');
  await page.selectOption('#ticket-select', 'T-H01-001-001');
  await page.click('#verify-btn');
  await page.waitForSelector('#result[data-state="ok"]', { timeout: 10000 });
  assert.match(await page.textContent('#result-title'), /核验通过/);
  const metaText = await page.locator('#result-meta').innerText();
  assert.ok(metaText.includes('T-H01-001-001'));
  assert.ok(metaText.includes('星海主厅'));

  // 点击“运维排障”才载入懒加载 chunk 并打开面板。
  await page.click('#ops-entry');
  await page.waitForSelector('.ops-overlay', { timeout: 10000 });
  await page.waitForSelector('#ops-table-body tr[data-pkg="PKG-008"]', { timeout: 15000 });
  assert.ok(opsRequests.some((u) => u.includes('ops-panel.js')), '点击后排障模块必须被动态载入');

  const row8 = page.locator('tr[data-pkg="PKG-008"]');
  assert.equal(await row8.getAttribute('data-code'), 'E_SIG_INVALID');
  const row6 = page.locator('tr[data-pkg="PKG-006"]');
  await page.waitForFunction(() => document.querySelector('tr[data-pkg="PKG-006"]')?.dataset.code === 'E_ISSUER_REVOKED');
  const opsText = await page.locator('.ops-panel').innerText();
  assert.ok(opsText.includes('ISS-909'), '运维面板必须明列失效发行号');
  assert.ok(opsText.includes('E_ISSUER_REVOKED'));
  assert.ok(opsText.includes('E_SIG_INVALID'));
  assert.ok(opsText.includes('E_ISSUER_REVOKED × 6'));
  assert.ok(opsText.includes('E_SIG_INVALID × 6'));
  assert.ok(opsText.includes('通过 28/40'));

  // 推送 CRL v2：ISS-101 即时被撤（PKG-001 翻为 E_ISSUER_REVOKED），邻厅 ISS-202 的 PKG-009 仍通过。
  await page.click('#ops-push-crl2');
  await page.waitForFunction(
    () => document.querySelector('tr[data-pkg="PKG-001"]')?.dataset.code === 'E_ISSUER_REVOKED',
    null, { timeout: 15000 },
  );
  const row9 = page.locator('tr[data-pkg="PKG-009"]');
  await page.waitForFunction(
    () => document.querySelector('tr[data-pkg="PKG-009"]')?.dataset.ok === 'true',
    null, { timeout: 15000 },
  );
  assert.equal(await row9.getAttribute('data-code'), 'OK_ADMIT');

  assert.deepEqual(pageErrors, [], `浏览器不应有未捕获异常：${pageErrors.join(' | ')}`);
  await context.close();
});

test('关三-B：闸机台演练篡改/撤销/止闸/满员/邻厅/换版滞旧，流水封存且刷新可恢复', async (t) => {
  if (!browserReady) return t.skip('Chromium 不可用');
  const { context, page, pageErrors } = await newPage();
  await page.goto(`${BASE}/gate`, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => {
    const b = document.getElementById('g-admit-btn');
    return b && !b.disabled && document.querySelectorAll('#hall-cards .hall-card').length === 5;
  }, null, { timeout: 20000 });

  const codeChip = () => page.locator('#g-result-code');
  const waitCode = async (code) => {
    await page.waitForFunction((c) => document.getElementById('g-result-code')?.textContent.includes(c), code, { timeout: 12000 });
  };

  // 篡改包。
  await page.click('#scn-tamper');
  await page.waitForSelector('#g-result[data-state="deny"]');
  await waitCode('E_SIG_INVALID');
  assert.ok((await page.locator('#ledger-body').innerText()).includes('E_SIG_INVALID'));

  // 已撤发行号。
  await page.click('#scn-revoked');
  await page.waitForSelector('#g-result[data-state="deny"]');
  await waitCode('E_ISSUER_REVOKED');
  assert.ok((await page.locator('#g-result-grid').innerText()).includes('ISS-909'));

  // 合 H01 止闸锁。
  await page.click('#scn-stop');
  await page.waitForSelector('#g-result[data-state="deny"]');
  await waitCode('E_GATE_STOP_LOCK');
  assert.match(await page.locator(`.hall-card[data-hall="H01"] [data-hall-badge="H01"]`).textContent(), /止闸/);

  // 隔壁邻厅小厅照常放行。
  await page.click('#scn-neighbor-h02');
  await page.waitForSelector('#g-result[data-state="allow"]');
  await waitCode('OK_ADMIT');

  // H05 满员。
  await page.click('#scn-full');
  await page.waitForSelector('#g-result[data-state="deny"]');
  await waitCode('E_HALL_CAPACITY');
  assert.ok((await page.locator('#g-result-grid').innerText()).includes('60 / 60'));

  // 主厅有效票（会先解除 H01 止闸并设定人数）。
  await page.click('#scn-valid-h01');
  await page.waitForSelector('#g-result[data-state="allow"]');
  await waitCode('OK_ADMIT');

  // 清单换版 v2。
  await page.click('#rollover-btn');
  await page.waitForFunction(() => document.getElementById('g-wl-version')?.textContent.includes('v2'), null, { timeout: 10000 });

  // 换版后仍为 v1 的 PKG-002 消费滞旧。
  await page.click('#scn-stale');
  await page.waitForSelector('#g-result[data-state="deny"]');
  await waitCode('E_WL_VERSION_STALE');

  // 换版后 PKG-001 的新票按 v2 落账放行。
  await page.click('#scn-valid-h01');
  await page.waitForSelector('#g-result[data-state="allow"]');
  await waitCode('OK_ADMIT');
  assert.ok((await page.locator('#g-result-grid').innerText()).includes('WL-20261210-v2'));

  // 封存历史并验链。
  await page.click('#ledger-seal');
  await page.waitForFunction(() => document.getElementById('chain-status')?.classList.contains('ok'), null, { timeout: 10000 });
  assert.match(await page.textContent('#chain-status'), /哈希链完整/);
  const rowCountBefore = await page.locator('#ledger-body tr').count();
  assert.ok(rowCountBefore >= 9, `演练应产生至少 9 条流水，实际 ${rowCountBefore}`);

  // 刷新页面：流水从 localStorage 恢复并自动验链。
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForFunction(() => {
    const b = document.getElementById('g-admit-btn');
    return b && !b.disabled;
  }, null, { timeout: 20000 });
  await page.waitForFunction(() => document.getElementById('chain-status')?.classList.contains('ok'), null, { timeout: 15000 });
  const rowCountAfter = await page.locator('#ledger-body tr').count();
  assert.equal(rowCountAfter, rowCountBefore, '刷新后流水必须完整恢复');
  assert.match(await page.textContent('#chain-status'), /哈希链完整/);

  // 闸机界面 DOM 与加载脚本不含私钥块/源目录。
  const html = await page.content();
  assert.ok(!html.includes('PRIVATE KEY-----'));
  assert.ok(!/\/workspace\//.test(html));

  assert.deepEqual(pageErrors, [], `闸机页不应有未捕获异常：${pageErrors.join(' | ')}`);
  await context.close();
});
