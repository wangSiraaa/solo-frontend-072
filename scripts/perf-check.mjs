// 性能与内存硬指标实测：
//   1) 40 份票包冷批量验签 <= 200 ms（全新 store，40 次包签名验签全部实跑）；
//   2) 批量后堆内存增幅 <= 10 MiB（配合 node --expose-gc 前后 GC）。
// 同时给出热缓存（完整性结果命中）耗时与进程 RSS 作为旁证。

import { deriveRuntime } from '../src/core/derive.js';
import { WhitelistStore } from '../src/core/verifier.js';
import { importPublicJwk } from '../src/core/crypto.js';
import { WL_VERSION } from '../src/core/plan.js';
import { pathToFileURL } from 'node:url';

export const BATCH_BUDGET_MS = 200;
export const MEM_BUDGET_BYTES = 10 * 1024 * 1024;

function mb(n) {
  return (n / 1024 / 1024).toFixed(2) + ' MiB';
}

export async function runPerfCheck() {
  const runtime = await deriveRuntime();
  const rootPublicKey = await importPublicJwk(runtime.root.publicJwk);
  const issuerNames = Object.fromEntries(runtime.issuers.map((i) => [i.issuerId, i.name]));

  // ---- 冷批量：全新 store，签名缓存为空 ----
  const coldStore = await WhitelistStore.create({
    rootPublicKey,
    crlEnvelope: runtime.crl,
    packages: runtime.packages,
    activeVersion: WL_VERSION,
    issuerNames,
  });
  const coldStart = performance.now();
  const coldResults = await coldStore.verifyAll(runtime.packages, { concurrency: 8 });
  const coldMs = Number((performance.now() - coldStart).toFixed(3));

  // 热缓存一轮（密码学结果按摘要命中，只剩实时策略判定）。
  const warmStart = performance.now();
  await coldStore.verifyAll(runtime.packages);
  const warmMs = Number((performance.now() - warmStart).toFixed(3));

  // ---- 内存增幅：派生数据先就绪并保留，基线在批前 GC 后取 ----
  const memRuntime = await deriveRuntime();
  const memRoot = await importPublicJwk(memRuntime.root.publicJwk);
  const memStore = await WhitelistStore.create({
    rootPublicKey: memRoot,
    crlEnvelope: memRuntime.crl,
    packages: memRuntime.packages,
    activeVersion: WL_VERSION,
    issuerNames,
  });
  globalThis.gc?.();
  const heapBefore = process.memoryUsage().heapUsed;
  const rssBefore = process.memoryUsage().rss;
  const memResults = await memStore.verifyAll(memRuntime.packages, { concurrency: 8 });
  // 保留结果与缓存（模拟批量预验后的可信缓存驻留）。
  globalThis.gc?.();
  const heapAfter = process.memoryUsage().heapUsed;
  const rssAfter = process.memoryUsage().rss;
  const heapDelta = heapAfter - heapBefore;
  const rssDelta = rssAfter - rssBefore;

  const okCount = coldResults.filter((r) => r.ok).length;
  const codeCounts = {};
  for (const r of coldResults) codeCounts[r.code] = (codeCounts[r.code] ?? 0) + 1;

  const report = {
    packages: runtime.packages.length,
    coldBatchMs: coldMs,
    warmBatchMs: warmMs,
    signatureVerifyCalls: coldStore.signatureVerifyCalls,
    okCount,
    codeCounts,
    heapBefore,
    heapAfter,
    heapDelta,
    rssDelta,
    memBudgetBytes: MEM_BUDGET_BYTES,
    batchBudgetMs: BATCH_BUDGET_MS,
    pass: coldMs <= BATCH_BUDGET_MS && heapDelta <= MEM_BUDGET_BYTES && coldResults.length === 40 && okCount === 28,
    memoryNote: `heap 增幅 ${mb(heapDelta)}（预算 10 MiB）；RSS 增幅 ${mb(rssDelta)}`,
  };
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const r = await runPerfCheck();
  console.log('[perf] 40 份冷批量验签:', r.coldBatchMs, 'ms（预算', r.batchBudgetMs, 'ms）');
  console.log('[perf] 热缓存批量:', r.warmBatchMs, 'ms；实跑包签名验签次数:', r.signatureVerifyCalls);
  console.log('[perf] 分类:', JSON.stringify(r.codeCounts), '；通过', r.okCount + '/40');
  console.log('[perf]', r.memoryNote);
  console.log('[perf] 结论:', r.pass ? 'PASS' : 'FAIL');
  process.exit(r.pass ? 0 : 1);
}
