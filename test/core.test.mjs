// 关一：四十份票包统一载荷的离线密码验签实测。
// 覆盖：现场派生形态、28/6/6 混合分类、单字节篡改实拦、已撤发行号实拦、
// 邻厅有效发行顺过、撤销表换版鲜度、在期窗口、版本策略、私钥不入序列化。

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveRuntime } from '../src/core/derive.js';
import { WhitelistStore, summarize } from '../src/core/verifier.js';
import { importPublicJwk, verifyCanonical, generateEcdsaKeyPair, signCanonical } from '../src/core/crypto.js';
import { canonicalBytes } from '../src/core/encoding.js';
import { CODE } from '../src/core/codes.js';
import { PACKAGE_PLAN, PLAN_COUNTS, WL_VERSION, CRL_VERSION_V2 } from '../src/core/plan.js';

const TAMPER_N = [8, 14, 21, 24, 29, 38];
const REVOKED_N = [6, 13, 22, 30, 33, 39];

let RT;
let rootKey;
let issuerNames;

test.before(async () => {
  RT = await deriveRuntime();
  rootKey = await importPublicJwk(RT.root.publicJwk);
  issuerNames = Object.fromEntries(RT.issuers.map((i) => [i.issuerId, i.name]));
});

async function makeStore(overrides = {}) {
  return WhitelistStore.create({
    rootPublicKey: rootKey,
    crlEnvelope: RT.crl,
    packages: RT.packages,
    activeVersion: WL_VERSION,
    issuerNames,
    ...overrides,
  });
}

function artifactByN(n) {
  return RT.packages.find((p) => p.n === n);
}

test('现场派生：40 包、密钥/凭证/两版撤销表/篡改证据齐备且私钥不进可序列化公开运行时', () => {
  assert.equal(RT.packages.length, 40);
  assert.deepEqual(PLAN_COUNTS, { valid: 28, tampered: 6, revoked: 6 });
  assert.equal(RT.tamperEvidence.length, 6);
  for (const ev of RT.tamperEvidence) {
    assert.equal(ev.diffBytes, 1, `${ev.packageId} 必须恰好相差 1 字节`);
    assert.match(ev.byteBefore, /^[0-9a-f]{2}$/);
    assert.match(ev.byteAfter, /^[0-9a-f]{2}$/);
  }
  assert.equal(RT.crlVersions.length, 2);
  assert.equal(RT.crl.crl.version, 'CRL-20261210-v1');
  assert.equal(RT.crlVersions[1].crl.version, CRL_VERSION_V2);
  // 公开运行时序列化结果不得含 PEM 私钥块或 JWK 私钥 d 实值。
  const serialized = JSON.stringify(RT);
  assert.ok(!serialized.includes('PRIVATE KEY-----'));
  assert.ok(!/"d"\s*:\s*"[A-Za-z0-9_-]{24,}"/.test(serialized));
  // 根/发行公钥 JWK 只有 x/y，没有 d。
  assert.equal(RT.root.publicJwk.d, undefined);
  for (const i of RT.issuers) assert.equal(i.publicJwk.d, undefined);
  // 换版样例只含 PKG-001 / PKG-009。
  assert.deepEqual(RT.rollover.packages.map((p) => p.id).sort(), ['PKG-001', 'PKG-009']);
});

test('canonical 编码键序无关且稳定，签名/验签闭环成立', async () => {
  const a = { b: 1, a: { d: 2, c: 3 }, arr: [1, { y: 2, x: 1 }] };
  const b = { arr: [1, { x: 1, y: 2 }], a: { c: 3, d: 2 }, b: 1 };
  assert.equal(Buffer.from(canonicalBytes(a)).toString('utf8'), Buffer.from(canonicalBytes(b)).toString('utf8'));
  const kp = await generateEcdsaKeyPair();
  const sig = await signCanonical(kp.privateKey, a);
  assert.equal(await verifyCanonical(kp.publicKey, b, sig), true);
  assert.equal(await verifyCanonical(kp.publicKey, { ...b, b: 2 }, sig), false);
  assert.equal(await verifyCanonical(kp.publicKey, b, 'not-a-signature'), false);
});

test('40 份批量验签分类精确：28 过 / 6 篡改 E_SIG_INVALID / 6 撤发行 E_ISSUER_REVOKED', async () => {
  const store = await makeStore();
  const results = await store.verifyAll(RT.packages, { concurrency: 8 });
  const sum = summarize(results);
  assert.equal(results.length, 40);
  assert.equal(sum.ok, 28);
  assert.equal(sum.denied, 12);
  assert.deepEqual(sum.byCode[CODE.OK], 28);
  assert.deepEqual(sum.byCode[CODE.SIG_INVALID], 6);
  assert.deepEqual(sum.byCode[CODE.ISSUER_REVOKED], 6);

  for (const n of TAMPER_N) {
    const r = results.find((x) => x.packageId === `PKG-${String(n).padStart(3, '0')}`);
    assert.equal(r.code, CODE.SIG_INVALID, `PKG-${n} 单字节篡改必须被签名校验拦截`);
    assert.equal(r.checks.packageSignature, false);
    assert.equal(r.checks.credentialSignature, true);
  }
  for (const n of REVOKED_N) {
    const r = results.find((x) => x.packageId === `PKG-${String(n).padStart(3, '0')}`);
    assert.equal(r.code, CODE.ISSUER_REVOKED, `PKG-${n} 已撤发行号必须被撤销比对拦截`);
    assert.equal(r.details.revokedIssuerId, 'ISS-909');
    assert.equal(r.checks.packageSignature, true, '撤销包签名本身合法，死在撤销状态而非签名');
  }
  // 其余全部 OK，且覆盖五个厅与三个有效发行号。
  const okResults = results.filter((r) => r.ok);
  const halls = new Set(okResults.map((r) => r.hallId));
  assert.deepEqual([...halls].sort(), ['H01', 'H02', 'H03', 'H04', 'H05']);
  const issuers = new Set(okResults.map((r) => r.issuerId));
  assert.deepEqual([...issuers].sort(), ['ISS-101', 'ISS-202', 'ISS-303']);
});

test('邻厅有效包顺过：H02 萤火邻厅 ISS-202 与 H04 ISS-303 全部放行', async () => {
  const store = await makeStore();
  for (const n of [9, 10, 11, 12, 15, 16, 25, 26, 27, 28, 31, 32, 34, 35, 36, 37, 40]) {
    const r = await store.verifyArtifact(artifactByN(n));
    assert.equal(r.ok, true, `PKG-${n} 应顺过，实际 ${r.code}`);
  }
  // 同厅内的异常包仍被拦（H02 的 PKG-013 撤销、PKG-014 篡改）。
  assert.equal((await store.verifyArtifact(artifactByN(13))).code, CODE.ISSUER_REVOKED);
  assert.equal((await store.verifyArtifact(artifactByN(14))).code, CODE.SIG_INVALID);
});

test('对完好包再做任意单字节翻转也必被拦（不依赖剧本标记或文件名）', async () => {
  const store = await makeStore();
  const good = artifactByN(1);
  const parsed = JSON.parse(new TextDecoder().decode(good.bytes));
  // 1) 在 payload 票号 ASCII 区翻转末位（保持 JSON 合法）-> 必须 E_SIG_INVALID。
  const ticketId = parsed.payload.tickets[0].ticketId;
  const idBytes = new TextEncoder().encode(ticketId);
  const fileBytes = good.bytes;
  const off = indexOfBytes(fileBytes, idBytes) + idBytes.length - 1;
  const flipped = fileBytes.slice();
  flipped[off] ^= 0x01;
  const r1 = await store.verifyArtifact({ ...good, bytes: flipped, sha256: undefined });
  assert.equal(r1.code, CODE.SIG_INVALID);
  // 2) 在签名段中部翻转一个字节 -> 签名校验失败（或结构损坏），绝不放行。
  const sigStart = Buffer.from(fileBytes).indexOf(`"sig":"`);
  assert.ok(sigStart > 0);
  const sigByteOff = sigStart + `"sig":"`.length + 12;
  const flipSig = fileBytes.slice();
  flipSig[sigByteOff] = flipSig[sigByteOff] === 0x41 ? 0x42 : 0x41;
  const r2 = await store.verifyArtifact({ ...good, bytes: flipSig, sha256: undefined });
  assert.ok([CODE.SIG_INVALID, CODE.PKG_MALFORMED].includes(r2.code));
  assert.equal(r2.ok, false);
  // 3) 破坏 JSON 结构 -> PKG_MALFORMED。
  const broken = new TextEncoder().encode(
    new TextDecoder().decode(good.bytes).replace('"payload"', '"payloadxx"').slice(0, 200) + '{}',
  );
  const r3 = await store.verifyArtifact({ ...good, bytes: broken, sha256: undefined });
  assert.equal(r3.ok, false);
});

test('撤销表换版实时生效且不触发包签名重验（鲜度与缓存的平衡）', async () => {
  const store = await makeStore();
  let r = await store.verifyArtifact(artifactByN(1)); // ISS-101
  assert.equal(r.ok, true);
  const callsAfterFirst = store.signatureVerifyCalls;
  assert.equal(callsAfterFirst, 1);

  await store.applyCrl(RT.crlVersions[1]); // v2 追加吊销 ISS-101
  assert.equal(store.crlVersion, CRL_VERSION_V2);
  r = await store.verifyArtifact(artifactByN(1));
  assert.equal(r.code, CODE.ISSUER_REVOKED);
  assert.equal(r.details.revokedIssuerId, 'ISS-101');
  // 换表后重验同一包：密码学完整性命中缓存，不新增包签名验签。
  assert.equal(r.cached, true);
  assert.equal(store.signatureVerifyCalls, callsAfterFirst);

  const neighbor = await store.verifyArtifact(artifactByN(9)); // ISS-202 邻厅（首次验，需实签）
  assert.equal(neighbor.ok, true);
  const callsAfterNeighbor = store.signatureVerifyCalls;
  assert.equal(callsAfterNeighbor, callsAfterFirst + 1);
  const neighborAgain = await store.verifyArtifact(artifactByN(9));
  assert.equal(neighborAgain.cached, true);
  assert.equal(store.signatureVerifyCalls, callsAfterNeighbor);

  // 伪造撤销表（改条目、无有效根签名）必须被拒。
  const fake = JSON.parse(JSON.stringify(RT.crlVersions[1]));
  fake.crl.revoked.push({ issuerId: 'ISS-202', serial: 'x' });
  await assert.rejects(() => store.applyCrl(fake), (err) => err.code === CODE.CRL_BAD_SIGNATURE);
  assert.equal(store.crlVersion, CRL_VERSION_V2, '被拒后仍保持原撤销表');
});

test('在期窗口与白名单版本策略按实时时钟/当前版本判定', async () => {
  const futureStore = await makeStore({ now: () => RT.derivedAt + 24 * 3600 * 1000 });
  const r = await futureStore.verifyArtifact(artifactByN(1));
  assert.equal(r.code, CODE.SESSION_NOT_IN_PERIOD);

  const v2OnlyStore = await makeStore({ activeVersion: 'WL-20261210-v9' });
  const r2 = await v2OnlyStore.verifyArtifact(artifactByN(1));
  assert.equal(r2.code, CODE.WL_VERSION_STALE);

  const lenient = await makeStore({ activeVersion: 'WL-20261210-v9' });
  const r3 = await lenient.verifyArtifact(artifactByN(1), { enforceVersion: false });
  assert.equal(r3.ok, true);
});

test('公开安全文案不含结构化拒码/堆栈/路径', async () => {
  for (const code of [CODE.SIG_INVALID, CODE.ISSUER_REVOKED, CODE.PKG_MALFORMED, CODE.INTERNAL]) {
    const msg = (await import('../src/core/codes.js')).publicMessage(code);
    assert.ok(!msg.includes(code));
    assert.ok(!/at\s+\w+|\.stack|\/workspace|\/home\//.test(msg));
    assert.ok(msg.length > 0);
  }
});

function indexOfBytes(haystack, needle) {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}
