// 历史流水：仅追加（append-only）哈希链。
//  - 每条记录落账后即 Object.freeze，外部无法改写；
//  - hash = SHA256(canonical(seq, ts, payload, prevHash))，任何旧记录被改动
//    都会让 verifyChain 在断裂点报错 E_LEDGER_TAMPERED；
//  - seal() 对当前链头加盖封存记录；load() 反序列化时强制验链；
//  - 类不提供 update/delete 方法，“永久锁定”是结构保证而非约定。

import { sha256Hex } from './crypto.js';
import { canonicalBytes } from './encoding.js';
import { CODE, GateError } from './codes.js';

function hashEntry(entryWithoutHash, prevHash) {
  return sha256Hex(canonicalBytes({ ...entryWithoutHash, prevHash }));
}

const GENESIS_HASH = '0'.repeat(64);

export class Ledger {
  #entries = [];
  #seal = null;

  constructor() {
    // 创世锚点：prevHash = 64 个 0，链头从 GENESIS_HASH 开始。
  }

  get length() {
    return this.#entries.length;
  }

  get sealed() {
    return this.#seal !== null;
  }

  /**
   * 追加一条流水。event 字段全部进入哈希。
   * @returns 冻结后的记录（含 seq/hash/prevHash）
   */
  async append(event) {
    const seq = this.#entries.length + 1;
    const prevHash = seq === 1 ? GENESIS_HASH : this.#entries[seq - 2].hash;
    const base = {
      seq,
      ts: event.ts ?? Date.now(),
      type: event.type ?? 'GATE_DECISION',
      ...event,
    };
    delete base.hash;
    const hash = await hashEntry(base, prevHash);
    const record = Object.freeze({ ...base, prevHash, hash });
    this.#entries.push(record);
    return record;
  }

  // 返回冻结快照（副本），调用方改不动内部链。
  all() {
    return this.#entries.map((e) => Object.freeze({ ...e }));
  }

  last() {
    const e = this.#entries.at(-1);
    return e ? Object.freeze({ ...e }) : null;
  }

  // 验链：重算每条哈希并核对首尾衔接；seal 是对“封存点前缀”的检查点，
  // 封存之后允许继续追加（新记录接在链后），但封存点之前的历史必须与封存一致。
  async verifyChain() {
    let prev = GENESIS_HASH;
    let sealedHeadHash = null;
    for (let i = 0; i < this.#entries.length; i++) {
      const e = this.#entries[i];
      const { hash, prevHash, ...body } = e;
      if (prevHash !== prev) {
        return { ok: false, brokenAt: e.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const recomputed = await hashEntry(body, prevHash);
      if (recomputed !== hash) {
        return { ok: false, brokenAt: e.seq, reason: 'ENTRY_HASH_MISMATCH' };
      }
      prev = hash;
      if (this.#seal && e.seq === this.#seal.headSeq) sealedHeadHash = hash;
    }
    if (this.#seal) {
      const sealExpected = await sha256Hex(
        canonicalBytes({ seal: true, headSeq: this.#seal.headSeq, headHash: this.#seal.headHash, sealedAt: this.#seal.sealedAt }),
      );
      const checkpointHash = this.#seal.headSeq === 0 ? GENESIS_HASH : sealedHeadHash;
      if (checkpointHash !== this.#seal.headHash || this.#seal.sealHash !== sealExpected) {
        return { ok: false, brokenAt: this.#seal.headSeq, reason: 'SEAL_MISMATCH' };
      }
    }
    return { ok: true, entries: this.#entries.length, headHash: prev, sealed: this.#seal !== null };
  }

  // 封存历史：记录当前链头。封存后仍可追加新流水（新记录接在链后），
  // 但封存点之前的历史已被哈希与封存双重固定。
  async seal(label = 'routine-seal') {
    const head = this.#entries.at(-1);
    const headHash = head ? head.hash : GENESIS_HASH;
    const sealedAt = Date.now();
    const sealHash = await sha256Hex(
      canonicalBytes({ seal: true, headSeq: this.#entries.length, headHash, sealedAt }),
    );
    this.#seal = Object.freeze({ label, headSeq: this.#entries.length, headHash, sealedAt, sealHash });
    return Object.freeze({ ...this.#seal });
  }

  getSeal() {
    return this.#seal ? Object.freeze({ ...this.#seal }) : null;
  }

  toJSON() {
    return { format: 'echo-gate-ledger/1', entries: this.all(), seal: this.getSeal() };
  }

  // 从持久化 JSON 恢复；任何篡改/断链立即抛结构化错误。
  static async load(json) {
    const data = typeof json === 'string' ? JSON.parse(json) : json;
    if (!data || data.format !== 'echo-gate-ledger/1' || !Array.isArray(data.entries)) {
      throw new GateError(CODE.LEDGER_TAMPERED, { reason: 'BAD_LEDGER_FORMAT' });
    }
    const ledger = new Ledger();
    for (const e of data.entries) {
      // 直接按既定哈希入链：append 会重算，故这里用内部填充方式。
      ledger.#entries.push(Object.freeze({ ...e }));
    }
    if (data.seal) ledger.#seal = Object.freeze({ ...data.seal });
    const check = await ledger.verifyChain();
    if (!check.ok) {
      throw new GateError(CODE.LEDGER_TAMPERED, { brokenAt: check.brokenAt, reason: check.reason });
    }
    return ledger;
  }
}
