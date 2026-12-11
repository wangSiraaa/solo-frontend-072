// 场馆入场闸机放行台（核心逻辑，UI 与自动化测试共用）。
// 输入：核验终端产出的“已验场次 + 发行号 + 票包”。
// 放行前额外过三道物理/业务红线：
//   1) 应急止闸总锁 / 本厅止闸锁；
//   2) 本厅实时容量红线（occupancy >= capacity 即拦）；
//   3) 票号归属与一次性消费（已核销旧票重放拦截 = 消费滞旧）。
// 每一次判定（含拒验）都随当前白名单版本落哈希链流水；换版不换账本，
// 历史流水永久锁定（见 Ledger）。

import { CODE, publicMessage, GateError } from './codes.js';
import { HALLS, HALL_BY_ID } from './plan.js';
import { Ledger } from './ledger.js';

export class GateConsole {
  /**
   * @param {object} cfg
   * @param {import('./verifier.js').WhitelistStore} cfg.store
   * @param {Ledger} [cfg.ledger]
   * @param {Array} [cfg.halls]
   * @param {() => number} [cfg.now]
   * @param {string} [cfg.gateId]
   */
  constructor(cfg) {
    this.store = cfg.store;
    this.ledger = cfg.ledger ?? new Ledger();
    this.halls = cfg.halls ?? HALLS;
    this.now = cfg.now ?? (() => Date.now());
    this.gateId = cfg.gateId ?? 'GATE-CONSOLE-01';
    this.operator = cfg.operator ?? 'STAFF-OP-01';

    this.masterStop = false; // 应急止闸总锁（全场）
    this.stopLocks = new Map(this.halls.map((h) => [h.hallId, false]));
    this.occupancy = new Map(this.halls.map((h) => [h.hallId, 0]));
    this.consumedTickets = new Set();
    this.consumeInfo = new Map(); // ticketId -> { packageId, hallId, ledgerSeq, ts }
    this.decisionCount = 0;
  }

  bindStore(store) {
    this.store = store;
  }

  setMasterStop(locked) {
    this.masterStop = !!locked;
    return this.getLockState();
  }

  setStopLock(hallId, locked) {
    if (!HALL_BY_ID[hallId]) throw new GateError(CODE.HALL_UNKNOWN, { hallId });
    this.stopLocks.set(hallId, !!locked);
    return this.getLockState();
  }

  setOccupancy(hallId, count) {
    const hall = HALL_BY_ID[hallId];
    if (!hall) throw new GateError(CODE.HALL_UNKNOWN, { hallId });
    const n = Math.max(0, Math.floor(Number(count) || 0));
    this.occupancy.set(hallId, n);
    return this.hallState(hallId);
  }

  adjustOccupancy(hallId, delta) {
    const cur = this.occupancy.get(hallId) ?? 0;
    return this.setOccupancy(hallId, cur + delta);
  }

  hallState(hallId) {
    const hall = HALL_BY_ID[hallId];
    if (!hall) throw new GateError(CODE.HALL_UNKNOWN, { hallId });
    const occupancy = this.occupancy.get(hallId) ?? 0;
    return {
      hallId,
      name: hall.name,
      capacity: hall.capacity,
      occupancy,
      remaining: Math.max(0, hall.capacity - occupancy),
      full: occupancy >= hall.capacity,
      stopLocked: this.masterStop || !!this.stopLocks.get(hallId),
      hallStopLocked: !!this.stopLocks.get(hallId),
      masterStop: this.masterStop,
    };
  }

  getLockState() {
    return {
      masterStop: this.masterStop,
      halls: Object.fromEntries(this.halls.map((h) => [h.hallId, this.hallState(h.hallId)])),
    };
  }

  snapshot() {
    return {
      gateId: this.gateId,
      operator: this.operator,
      masterStop: this.masterStop,
      halls: this.halls.map((h) => this.hallState(h.hallId)),
      consumedCount: this.consumedTickets.size,
      decisionCount: this.decisionCount,
      ledgerLength: this.ledger.length,
      ledgerSealed: this.ledger.sealed,
      crlVersion: this.store?.crlVersion ?? null,
      activeVersion: this.store?.activeVersion ?? null,
    };
  }

  // 从已恢复的流水重建消费与在场人数（闸机重启场景）。
  hydrateFromLedger() {
    for (const e of this.ledger.all()) {
      if (e.type !== 'GATE_DECISION' || e.decision !== 'ALLOW') continue;
      if (e.ticketId && !this.consumedTickets.has(e.ticketId)) {
        this.consumedTickets.add(e.ticketId);
        this.consumeInfo.set(e.ticketId, {
          packageId: e.packageId,
          hallId: e.hallId,
          ledgerSeq: e.seq,
          ts: e.ts,
        });
      }
      if (e.hallId && typeof e.occupancyAfter === 'number') {
        // 流水记录的是当时落账后的人数；以最大已知值为准，避免旧记录回退。
        const cur = this.occupancy.get(e.hallId) ?? 0;
        if (e.occupancyAfter > cur) this.occupancy.set(e.hallId, e.occupancyAfter);
      }
    }
    return this.snapshot();
  }

  async #recordDecision(fields) {
    this.decisionCount++;
    return this.ledger.append({
      type: 'GATE_DECISION',
      ts: this.now(),
      gateId: this.gateId,
      operator: this.operator,
      ...fields,
    });
  }

  /**
   * 执行一次放行判定。
   * @param {object} req
   * @param {string} req.packageId 票包/白名单包 ID（如 PKG-001）
   * @param {string} [req.ticketId] 扫描到的票号；缺省表示包级场次核验
   * @param {string} [req.gateId]
   * @returns {Promise<GateDecision>}
   */
  async admit(req) {
    const packageId = req?.packageId;
    const ticketId = req?.ticketId ?? null;
    const gateId = req?.gateId ?? this.gateId;
    const t0 = performance.now();

    const artifact = this.store?.getPackage?.(packageId) ?? null;
    if (!artifact) {
      const record = await this.#recordDecision({
        decision: 'DENY',
        code: CODE.PKG_NOT_SYNCED,
        packageId: packageId ?? null,
        ticketId,
        gateId,
        hallId: null,
        sessionId: null,
        issuerId: null,
        issuerName: null,
        whitelistVersion: this.store?.activeVersion ?? null,
        detail: { reason: 'PACKAGE_NOT_IN_ACTIVE_SNAPSHOT' },
      });
      return this.#decision(false, CODE.PKG_NOT_SYNCED, {
        packageId, ticketId, gateId,
        details: { reason: 'PACKAGE_NOT_IN_ACTIVE_SNAPSHOT' },
        ledgerSeq: record.seq, ledgerHash: record.hash, ms: this.#ms(t0),
      });
    }

    // 第一关：离线密码验签 + 实时撤销/在期/版本。
    const verdict = await this.store.verifyArtifact(artifact);
    const ref = {
      packageId: verdict.packageId,
      ticketId,
      gateId,
      hallId: verdict.hallId,
      sessionId: verdict.sessionId,
      issuerId: verdict.issuerId,
      issuerName: verdict.issuerName,
      whitelistVersion: verdict.whitelistVersion,
    };

    if (!verdict.ok) {
      const record = await this.#recordDecision({
        decision: 'DENY',
        code: verdict.code,
        ...ref,
        detail: verdict.details ?? {},
      });
      return this.#decision(false, verdict.code, {
        ...ref,
        ...verdict, // 顶层展开 details/checks，供放行台与测试直接读取结构化拒码细节
        verdict,
        ledgerSeq: record.seq,
        ledgerHash: record.hash,
        ms: this.#ms(t0),
      });
    }

    // 第二关：厅配置。
    const hall = HALL_BY_ID[ref.hallId];
    if (!hall) {
      const record = await this.#recordDecision({
        decision: 'DENY',
        code: CODE.HALL_UNKNOWN,
        ...ref,
        detail: { hallId: ref.hallId },
      });
      return this.#decision(false, CODE.HALL_UNKNOWN, {
        ...ref, verdict,
        details: { hallId: ref.hallId },
        ledgerSeq: record.seq, ledgerHash: record.hash, ms: this.#ms(t0),
      });
    }

    // 第三关：应急止闸锁（总锁或本厅锁）。
    const hallLocked = !!this.stopLocks.get(hall.hallId);
    if (this.masterStop || hallLocked) {
      const scope = this.masterStop ? 'MASTER' : `HALL:${hall.hallId}`;
      const details = { lockScope: scope, masterStop: this.masterStop, hallStopLocked: hallLocked };
      const record = await this.#recordDecision({
        decision: 'DENY',
        code: CODE.GATE_STOP_LOCK,
        ...ref,
        detail: details,
      });
      return this.#decision(false, CODE.GATE_STOP_LOCK, {
        ...ref,
        verdict,
        details,
        hallState: this.hallState(hall.hallId),
        ledgerSeq: record.seq,
        ledgerHash: record.hash,
        ms: this.#ms(t0),
      });
    }

    // 第四关：厅内实时容量红线。
    const occupancy = this.occupancy.get(hall.hallId) ?? 0;
    if (occupancy >= hall.capacity) {
      const details = { occupancy, capacity: hall.capacity };
      const record = await this.#recordDecision({
        decision: 'DENY',
        code: CODE.HALL_FULL,
        ...ref,
        detail: details,
      });
      return this.#decision(false, CODE.HALL_FULL, {
        ...ref,
        verdict,
        details,
        hallState: this.hallState(hall.hallId),
        ledgerSeq: record.seq,
        ledgerHash: record.hash,
        ms: this.#ms(t0),
      });
    }

    // 第五关：票号归属与一次性消费。
    let ticketRecord = null;
    if (ticketId) {
      ticketRecord = (verdict.tickets ?? []).find((t) => t.ticketId === ticketId) ?? null;
      if (!ticketRecord) {
        const details = { ticketId };
        const record = await this.#recordDecision({
          decision: 'DENY',
          code: CODE.TICKET_UNKNOWN,
          ...ref,
          detail: details,
        });
        return this.#decision(false, CODE.TICKET_UNKNOWN, {
          ...ref, verdict, details,
          ledgerSeq: record.seq, ledgerHash: record.hash, ms: this.#ms(t0),
        });
      }
      const prior = this.consumeInfo.get(ticketId);
      if (prior) {
        const details = { firstConsumedSeq: prior.ledgerSeq, firstPackageId: prior.packageId };
        const record = await this.#recordDecision({
          decision: 'DENY',
          code: CODE.TICKET_CONSUMED,
          ...ref,
          seat: ticketRecord.seat ?? null,
          detail: details,
        });
        return this.#decision(false, CODE.TICKET_CONSUMED, {
          ...ref,
          verdict,
          ticket: ticketRecord,
          details,
          priorConsumption: prior,
          ledgerSeq: record.seq,
          ledgerHash: record.hash,
          ms: this.#ms(t0),
        });
      }
    }

    // ---- 放行提交：消费核销 + 在场人数 +1 + 随版本落账 ----
    const occupancyAfter = occupancy + 1;
    this.occupancy.set(hall.hallId, occupancyAfter);
    if (ticketId) {
      this.consumedTickets.add(ticketId);
      this.consumeInfo.set(ticketId, { packageId: ref.packageId, hallId: hall.hallId, ledgerSeq: null, ts: this.now() });
    }
    const record = await this.#recordDecision({
      decision: 'ALLOW',
      code: CODE.OK,
      ...ref,
      seat: ticketRecord?.seat ?? null,
      zone: ticketRecord?.zone ?? null,
      occupancyBefore: occupancy,
      occupancyAfter,
      capacity: hall.capacity,
    });
    if (ticketId) {
      this.consumeInfo.set(ticketId, { packageId: ref.packageId, hallId: hall.hallId, ledgerSeq: record.seq, ts: record.ts });
    }

    return this.#decision(true, CODE.OK, {
      ...ref,
      verdict,
      ticket: ticketRecord,
      seat: ticketRecord?.seat ?? null,
      hallState: { ...this.hallState(hall.hallId) },
      ledgerSeq: record.seq,
      ledgerHash: record.hash,
      record,
      ms: this.#ms(t0),
    });
  }

  #decision(allowed, code, extra) {
    return {
      allowed,
      code,
      publicMessage: publicMessage(code),
      at: this.now(),
      ...extra,
    };
  }

  #ms(t0) {
    return Number((performance.now() - t0).toFixed(3));
  }
}
