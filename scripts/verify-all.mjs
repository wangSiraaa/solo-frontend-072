// 三关总验收：
//   关一  实测离线密码验签：40 包分类（28 过 / 6 篡改拦 / 6 撤发行拦）+ 闸机场景
//   关二  公开/运维信息隔离：构建体积预算 + 懒加载边界 + 泄露扫描 + 浏览器 E2E
//   关三  闸机放行覆盖：换版落账 / 消费滞旧 / 止闸 / 满员 / 邻厅 / 老流水锁定
// 用法：node scripts/verify-all.mjs

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBuild } from './build.mjs';
import { runLeakScan } from './leak-scan.mjs';
import { runPerfCheck } from './perf-check.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const results = [];

function record(gate, name, ok, detail = '') {
  results.push({ gate, name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  [${gate}] ${name}${detail ? ' — ' + detail : ''}`);
}

console.log('================ 关二预备：公开编译件构建与体积 ================');
const manifest = await runBuild();
record('G2', '初始程序 <= 131000 字节', manifest.initialBytes <= manifest.budgetInitialBytes,
  `${manifest.initialBytes} B (mode=${manifest.mode})`);
record('G2', '运维模块独立懒加载产物存在', manifest.lazyBytes > 0 && manifest.lazyAssets.some((a) => a.endsWith('ops/ops-panel.js')),
  `ops chunk ${manifest.lazyBytes} B`);

console.log('\n================ 关二：公开信息泄露扫描 ================');
const scan = await runLeakScan();
record('G2', '无私钥/源目录/堆栈/Node 内置泄漏', scan.ok,
  scan.ok ? `扫描 ${scan.scannedFiles} 文件无阻断项` : `${scan.findings.length} 项发现`);
for (const f of scan.findings) console.log(`       ${f.rule} ${f.file}:${f.line ?? '-'} ${f.matched ?? f.detail ?? ''}`);

console.log('\n================ 关一：40 份批量验签时延与内存 ================');
const perf = await runPerfCheck();
record('G1', '40 份冷批量验签 <= 200 ms', perf.coldBatchMs <= perf.batchBudgetMs, `${perf.coldBatchMs} ms`);
record('G1', '批后堆内存增幅 <= 10 MiB', perf.heapDelta <= perf.memBudgetBytes, perf.memoryNote);
record('G1', '分类 28 有效 / 6 篡改 / 6 撤销', perf.pass && perf.okCount === 28, JSON.stringify(perf.codeCounts));

console.log('\n================ 关一/关三：Node 断言套件 ================');
const testFiles = [
  'test/core.test.mjs',
  'test/gate.test.mjs',
  'test/security.test.mjs',
  'test/perf.test.mjs',
  'test/e2e.test.mjs',
];
const t = spawnSync(process.execPath, ['--expose-gc', '--test', ...testFiles], {
  cwd: root,
  stdio: 'inherit',
  env: { ...process.env, ECHO_VERIFY_ALL: '1' },
});
record('G1/G3', 'node:test 全部用例（含浏览器 E2E）', t.status === 0, `exit=${t.status}`);

console.log('\n================ 验收汇总 ================');
const failed = results.filter((r) => !r.ok);
for (const r of results) console.log(`${r.ok ? '✅' : '❌'} [${r.gate}] ${r.name}`);
if (failed.length || t.status !== 0) {
  console.error(`\n验收未通过：${failed.length} 个脚本关卡失败，测试退出码 ${t.status}`);
  process.exit(1);
}
console.log('\n三关全部通过。');
