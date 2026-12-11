// 性能/内存硬指标（与 scripts/perf-check.mjs 同一实测入口）：
// 四十份冷批量验签 200 ms 落定；批后堆内存增幅限 10 MiB；分类必须为 28/6/6。

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runPerfCheck, BATCH_BUDGET_MS, MEM_BUDGET_BYTES } from '../scripts/perf-check.mjs';

test('40 份批量验签 200ms 内完成且批后内存增幅 <= 10MiB', async () => {
  const r = await runPerfCheck();
  assert.equal(r.packages, 40);
  assert.ok(r.coldBatchMs <= BATCH_BUDGET_MS, `冷批量 ${r.coldBatchMs}ms > ${BATCH_BUDGET_MS}ms`);
  assert.ok(r.heapDelta <= MEM_BUDGET_BYTES, `堆增幅 ${r.heapDelta} 字节 > ${MEM_BUDGET_BYTES}`);
  assert.equal(r.okCount, 28);
  assert.equal(r.codeCounts.E_SIG_INVALID, 6);
  assert.equal(r.codeCounts.E_ISSUER_REVOKED, 6);
  // 冷批量必须真的执行了 40 次包签名验签（而非缓存空转）。
  assert.equal(r.signatureVerifyCalls, 40);
  console.log(`[perf-test] cold=${r.coldBatchMs}ms warm=${r.warmBatchMs}ms heapΔ=${(r.heapDelta / 1048576).toFixed(2)}MiB`);
});
