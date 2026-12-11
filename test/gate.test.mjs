// 关三：闸机放行台覆盖清单换版、消费滞旧（重放/旧版本）、应急止闸、
// 满员拦阻、邻厅小厅照常，以及历史流水哈希链永久锁定与恢复。

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveRuntime } from '../src/core/derive.js';
import { WhitelistStore } from '../src/core/verifier.js';
import { GateConsole } from '../src/core/gate.js';
import { Ledger } from '../src/core/ledger.js';
import { importPublicJwk } from '../src/core/crypto.js';
import { CODE } from '../src/core/codes.js';
import { WL_VERSION, WL_VERSION_V2, HALL_BY_ID } from '../src/core/plan.js';

const RT = await deriveRuntime();
const ROOT_KEY = await importPublicJwk(RT.root.publicJwk);
const ISSUER_NAMES = Object.fromEntries(RT.issuers.map((i) => [i.issuerId, i.name]));

async function makeHarness({ version = WL_VERSION, crl = RT.crl, packages = RT.packages } = {}) {
  const store = await WhitelistStore.create({
    rootPublicKey: ROOT_KEY,
    crlEnvelope: crl,
    packages,
    activeVersion: version,
    issuerNames: ISSUER_NAMES,
  });
  const ledger = new Ledger();
  const gate = new GateConsole({ store, ledger, gateId: 'GATE-TEST-01' });
  return { store, ledger, gate };
}

function v2Packages() {
  const v2 = RT.rollover.packages;
  return RT.packages.map((p) => {
    if (p.id === 'PKG-001') return v2.find((x) => x.id === 'PKG-001');
    if (p.id === 'PKG-009') return v2.find((x) => x.id === 'PKG-009');
    return p;
  });
}

test('有效主厅票放行并随 v1 白名单版本落账，在场人数 +1，记录冻结', async () => {
  const { gate, ledger } = await makeHarness();
  const d = await gate.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-001' });
  assert.equal(d.allowed, true);
  assert.equal(d.code, CODE.OK);
  assert.equal(d.whitelistVersion, WL_VERSION);
  assert.equal(d.issuerId, 'ISS-101');
  assert.equal(d.hallId, 'H01');
  assert.equal(d.hallState.occupancy, 1);
  assert.equal(ledger.length, 1);
  const rec = ledger.all()[0];
  assert.equal(rec.decision, 'ALLOW');
  assert.equal(rec.whitelistVersion, WL_VERSION);
  assert.equal(Object.isFrozen(rec), true);
  assert.equal(typeof ledger.update, 'undefined');
  assert.equal(typeof ledger.remove, 'undefined');
});

test('应急止闸：合 H01 锁拦主厅，隔壁 H02 小厅有效票照常入场', async () => {
  const { gate } = await makeHarness();
  gate.setStopLock('H01', true);
  const blocked = await gate.admit({ packageId: 'PKG-002', ticketId: 'T-H01-002-001' });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.code, CODE.GATE_STOP_LOCK);
  assert.equal(blocked.details.lockScope, 'HALL:H01');
  assert.equal(gate.hallState('H01').occupancy, 0, '拒验不得增加在场人数');

  const neighbor = await gate.admit({ packageId: 'PKG-009', ticketId: 'T-H02-009-001' });
  assert.equal(neighbor.allowed, true);
  assert.equal(neighbor.code, CODE.OK);
  assert.equal(neighbor.hallId, 'H02');
  assert.equal(neighbor.hallState.occupancy, 1);

  // 总锁合上时连邻厅也拦；断开后恢复。
  gate.setMasterStop(true);
  const master = await gate.admit({ packageId: 'PKG-010', ticketId: 'T-H02-010-001' });
  assert.equal(master.code, CODE.GATE_STOP_LOCK);
  assert.equal(master.details.lockScope, 'MASTER');
  gate.setMasterStop(false);
  const recovered = await gate.admit({ packageId: 'PKG-010', ticketId: 'T-H02-010-002' });
  assert.equal(recovered.allowed, true);
});

test('容量红线：H05 满员立即拦阻，H04/H02 空余厅照常', async () => {
  const { gate } = await makeHarness();
  gate.setOccupancy('H05', HALL_BY_ID.H05.capacity); // 60/60
  const full = await gate.admit({ packageId: 'PKG-034', ticketId: 'T-H05-034-001' });
  assert.equal(full.allowed, false);
  assert.equal(full.code, CODE.HALL_FULL);
  assert.deepEqual(full.details, { occupancy: 60, capacity: 60 });

  const h04 = await gate.admit({ packageId: 'PKG-025', ticketId: 'T-H04-025-001' });
  assert.equal(h04.allowed, true);
  assert.equal(h04.hallState.occupancy, 1);

  const h02 = await gate.admit({ packageId: 'PKG-011', ticketId: 'T-H02-011-001' });
  assert.equal(h02.allowed, true);
});

test('篡改包与已撤发行号包在闸机当场拒验并落 DENY 流水', async () => {
  const { gate, ledger } = await makeHarness();
  const tampered = await gate.admit({ packageId: 'PKG-008', ticketId: 'T-H01-008-001' });
  assert.equal(tampered.allowed, false);
  assert.equal(tampered.code, CODE.SIG_INVALID);

  const revoked = await gate.admit({ packageId: 'PKG-006', ticketId: 'T-H01-006-001' });
  assert.equal(revoked.allowed, false);
  assert.equal(revoked.code, CODE.ISSUER_REVOKED);
  assert.equal(revoked.details.revokedIssuerId, 'ISS-909');

  assert.equal(ledger.length, 2);
  const codes = ledger.all().map((e) => e.code);
  assert.deepEqual(codes, [CODE.SIG_INVALID, CODE.ISSUER_REVOKED]);
  assert.equal(gate.hallState('H01').occupancy, 0);
});

test('消费滞旧：已核销票重放 E_TICKET_CONSUMED；非本包票号 E_TICKET_UNKNOWN', async () => {
  const { gate } = await makeHarness();
  const first = await gate.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-002' });
  assert.equal(first.allowed, true);
  const replay = await gate.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-002' });
  assert.equal(replay.allowed, false);
  assert.equal(replay.code, CODE.TICKET_CONSUMED);
  assert.equal(replay.details.firstConsumedSeq, first.ledgerSeq);

  const unknown = await gate.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-999' });
  assert.equal(unknown.code, CODE.TICKET_UNKNOWN);
});

test('清单换版：同一账本跨 v1/v2 落账；旧版包判消费滞旧；老流水锁定可验', async () => {
  const { gate, ledger } = await makeHarness();
  const a1 = await gate.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-001' });
  const a2 = await gate.admit({ packageId: 'PKG-009', ticketId: 'T-H02-009-001' });
  assert.equal(a1.whitelistVersion, WL_VERSION);
  assert.equal(a2.whitelistVersion, WL_VERSION);

  // 执行换版：新快照仅 PKG-001/009 为 v2 重签，当前版本切到 v2；账本不动。
  const storeV2 = await WhitelistStore.create({
    rootPublicKey: ROOT_KEY,
    crlEnvelope: RT.crl,
    packages: v2Packages(),
    activeVersion: WL_VERSION_V2,
    issuerNames: ISSUER_NAMES,
  });
  gate.bindStore(storeV2);
  await ledger.append({
    type: 'WHITELIST_ROLLOVER',
    code: 'WL_ROLLOVER_V2',
    decision: 'INFO',
    fromVersion: WL_VERSION,
    toVersion: WL_VERSION_V2,
    ts: Date.now(),
  });

  const b1 = await gate.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-002' });
  assert.equal(b1.allowed, true);
  assert.equal(b1.whitelistVersion, WL_VERSION_V2, '换版后的放行必须随 v2 落账');
  const b2 = await gate.admit({ packageId: 'PKG-009', ticketId: 'T-H02-009-002' });
  assert.equal(b2.allowed, true);
  assert.equal(b2.whitelistVersion, WL_VERSION_V2);

  // 仍停留在 v1 的 PKG-002 被判定版本滞旧（消费滞旧）。
  const stale = await gate.admit({ packageId: 'PKG-002', ticketId: 'T-H01-002-001' });
  assert.equal(stale.allowed, false);
  assert.equal(stale.code, CODE.WL_VERSION_STALE);
  assert.equal(stale.details.packageVersion, WL_VERSION);
  assert.equal(stale.details.activeVersion, WL_VERSION_V2);

  // 账本中 v1/v2 版本记录并存，链完整。
  const versions = ledger.all().filter((e) => e.type === 'GATE_DECISION' && e.decision === 'ALLOW').map((e) => e.whitelistVersion);
  assert.ok(versions.includes(WL_VERSION));
  assert.ok(versions.includes(WL_VERSION_V2));
  const chain = await ledger.verifyChain();
  assert.equal(chain.ok, true, chain.reason ?? '');
  assert.equal(chain.entries, ledger.length);

  // 封存后仍可追加，但封存点之前被固定；再次验链通过（seal 校验封存点前缀）。
  const seal = await ledger.seal('gate-test-final');
  assert.equal(seal.headSeq, ledger.length); // 封存点 = 当前最后一条（stale DENY，seq 6）
  const afterSeal = await gate.admit({ packageId: 'PKG-009', ticketId: 'T-H02-009-003' });
  assert.equal(afterSeal.allowed, true, '封存后新的 v2 放行仍可追加');
  assert.equal(afterSeal.whitelistVersion, WL_VERSION_V2);
  const chain2 = await ledger.verifyChain();
  assert.equal(chain2.ok, true, chain2.reason ?? '');
  assert.equal(chain2.sealed, true);

  // 快照对象冻结，外部改写抛错。
  const snapshot = ledger.all();
  assert.throws(() => { snapshot[0].decision = 'HACK'; }, TypeError);

  // 序列化 -> 篡改任意旧字段 -> 重载必须被 E_LEDGER_TAMPERED 拒绝。
  const json = ledger.toJSON();
  const tamperedJson = JSON.parse(JSON.stringify(json));
  tamperedJson.entries[0].decision = 'DENY'; // 把首条 ALLOW 改成 DENY
  await assert.rejects(() => Ledger.load(tamperedJson), (err) => err.code === CODE.LEDGER_TAMPERED);
  const tamperedHash = JSON.parse(JSON.stringify(json));
  tamperedHash.entries[2].hash = '0'.repeat(64);
  await assert.rejects(() => Ledger.load(tamperedHash), (err) => err.code === CODE.LEDGER_TAMPERED);

  // 未篡改的持久化可恢复，且恢复后消费状态/人数重建。
  const restored = await Ledger.load(JSON.parse(JSON.stringify(json)));
  assert.equal(restored.length, ledger.length);
  const gate2 = new GateConsole({ store: gate.store, ledger: restored });
  gate2.hydrateFromLedger();
  assert.equal(gate2.consumedTickets.has('T-H01-001-001'), true);
  assert.equal(gate2.consumedTickets.has('T-H01-001-002'), true);
  const replayAfterRestart = await gate2.admit({ packageId: 'PKG-001', ticketId: 'T-H01-001-001' });
  assert.equal(replayAfterRestart.code, CODE.TICKET_CONSUMED, '重启后旧消费记录仍生效');
});

test('当前快照缺少包时返回 PKG_NOT_SYNCED 并落账', async () => {
  const { gate } = await makeHarness();
  const d = await gate.admit({ packageId: 'PKG-999', ticketId: null });
  assert.equal(d.allowed, false);
  assert.equal(d.code, CODE.PKG_NOT_SYNCED);
});
