// 现场派发生成器（运维/同步管线入口）：
//   node scripts/provision.mjs
// 产出到 .runtime/sync/（已被 .gitignore 忽略，属于运行期缓存而非代码树）：
//   trust/root-public.jwk.json   根信任公钥（公开）
//   issuers/<ISS>.credential.json  发行凭证（根签名，公开）
//   crl-v1.json / crl-v2.json    两版签名撤销表（公开）
//   packages/PKG-001..040.json   40 份离线白名单包文件字节（含 6 份单字节篡改、
//                                6 份已撤发行号包，均为现场派生的攻击样本形态）
//   rollover/                    v2 换版重签样例
//   report.json                  实测分类与逐包结构化拒码（三关证据）
// 本脚本【不写出任何私钥】：根/发行私钥只存在于 deriveRuntime 的签名闭包内，
// 进程退出即消失。浏览器终端与 Node 测试走同一个 deriveRuntime，启动即现场派生。

import { mkdir, writeFile, rm } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deriveRuntime } from '../src/core/derive.js';
import { WhitelistStore, summarize } from '../src/core/verifier.js';
import { importPublicJwk } from '../src/core/crypto.js';
import { WL_VERSION } from '../src/core/plan.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, '.runtime', 'sync');

async function writeJson(rel, obj) {
  const file = path.join(out, rel);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  return rel;
}

async function main() {
  await rm(out, { recursive: true, force: true });
  await mkdir(out, { recursive: true });

  const rt = await deriveRuntime();
  const rootPublicKey = await importPublicJwk(rt.root.publicJwk);
  const issuerNames = Object.fromEntries(rt.issuers.map((i) => [i.issuerId, i.name]));
  const store = await WhitelistStore.create({
    rootPublicKey,
    crlEnvelope: rt.crl,
    packages: rt.packages,
    activeVersion: WL_VERSION,
    issuerNames,
  });
  const results = await store.verifyAll(rt.packages, { concurrency: 8 });
  const summary = summarize(results);

  await writeJson('trust/root-public.jwk.json', rt.root.publicJwk);
  for (const issuer of rt.issuers) {
    await writeJson(`issuers/${issuer.issuerId}.credential.json`, issuer.credential);
  }
  await writeJson('crl-v1.json', rt.crlVersions[0]);
  await writeJson('crl-v2.json', rt.crlVersions[1]);

  const manifest = { format: 'echo-whitelist-sync-manifest/1', generatedAt: new Date().toISOString(), version: WL_VERSION, files: [] };
  for (const pkg of rt.packages) {
    const rel = `packages/${pkg.fileName}`;
    const file = path.join(out, rel);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, pkg.bytes); // 直接写规范包文件字节（篡改包恰为 1 字节差异）
    manifest.files.push({ packageId: pkg.id, file: rel, sha256: pkg.sha256, kind: pkg.kind, hallId: pkg.hallId, issuerId: pkg.claimedIssuerId });
  }
  for (const pkg of rt.rollover.packages) {
    const rel = `rollover/${pkg.fileName}`;
    const file = path.join(out, rel);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, pkg.bytes);
    manifest.files.push({ packageId: pkg.id, file: rel, sha256: pkg.sha256, kind: pkg.kind, version: pkg.version });
  }
  await writeJson('whitelist-v2-manifest.json', rt.rollover.manifest);
  await writeJson('MANIFEST.json', manifest);

  const report = {
    generatedAt: new Date().toISOString(),
    derivedAt: rt.derivedAt,
    summary,
    tamperEvidence: rt.tamperEvidence,
    revokedIssuers: rt.crl.crl.revoked.map((r) => ({ issuerId: r.issuerId, serial: r.serial, reason: r.reason })),
    packages: results.map((r) => ({
      packageId: r.packageId,
      planKind: r.planKind,
      hallId: r.hallId,
      issuerId: r.issuerId,
      ok: r.ok,
      code: r.code,
      totalMs: r.totalMs,
      cached: r.cached,
      details: r.details ?? {},
    })),
    privateKeysWritten: false,
  };
  await writeJson('report.json', report);

  console.log('[provision] 公开同步材料已写入 .runtime/sync/（私钥未落盘）');
  console.log(`[provision] 40 包分类：通过 ${summary.ok} / 拒验 ${summary.denied}`, JSON.stringify(summary.byCode));
  console.log('[provision] 篡改证据：', rt.tamperEvidence.map((e) => `${e.packageId}(${e.diffBytes}B)`).join(', '));
}

main().catch((err) => {
  console.error('[provision] 失败：', err?.code ? err.code : err?.message ?? err);
  process.exit(1);
});
