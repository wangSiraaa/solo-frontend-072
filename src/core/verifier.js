// 离线白名单核验器（票务核验终端与闸机放行台共用）。
//
// 架构取舍（题目要求的时延/鲜度平衡）：
//  - 密码学完整性（根凭证链 + 发行号签名 + 票包字节摘要）按包内容摘要缓存，
//    批量预验后最快；40 份冷批量验签在 P-256 下为毫秒级（见 perf 测试）。
//  - 撤销状态、在期窗口、白名单版本号每次判定都实时读取当前快照，
//    撤销表换版只需 applyCrl()，无需整批重验签名，也不会整批失效。
//  - 批量运行器带并发上限与进度回调，浏览器侧可分片 yield，避免压住主线程。

import { verifyCanonical, importPublicJwk, sha256Hex } from './crypto.js';
import { CODE, publicMessage, GateError } from './codes.js';

function deny(partial) {
  return {
    ok: false,
    code: CODE.INTERNAL,
    publicMessage: publicMessage(CODE.INTERNAL),
    packageId: null,
    hallId: null,
    hallName: null,
    sessionId: null,
    issuerId: null,
    issuerName: null,
    whitelistVersion: null,
    tickets: null,
    details: {},
    checks: {},
    cached: false,
    cryptoMs: 0,
    totalMs: 0,
    ...partial,
  };
}

export class WhitelistStore {
  /**
   * @param {object} cfg
   * @param {CryptoKey} cfg.rootPublicKey 根信任公钥
   * @param {object} cfg.crlEnvelope 首版已签名撤销表 {crl, sig}
   * @param {Array} cfg.packages 票包产物（含 bytes）
   * @param {string} [cfg.activeVersion] 当前同步白名单版本；设置后对旧版本包判 E_WL_VERSION_STALE
   * @param {Record<string,string>} [cfg.issuerNames]
   * @param {() => number} [cfg.now]
   */
  constructor(cfg) {
    this.rootPublicKey = cfg.rootPublicKey;
    this.crlEnvelope = cfg.crlEnvelope ?? null;
    this.packages = new Map((cfg.packages ?? []).map((p) => [p.id, p]));
    this.activeVersion = cfg.activeVersion ?? null;
    this.issuerNames = cfg.issuerNames ?? {};
    this.now = cfg.now ?? (() => Date.now());

    this._crlVerified = false;
    this._issuerKeyCache = new Map(); // issuerId#serial -> CryptoKey
    this._credCache = new Map();       // credential 摘要 -> 凭证校验结果
    this._sigCache = new Map();        // 包字节 sha256 -> 签名是否通过
    this._verifyCalls = 0;             // 实际执行的包签名验签次数（缓存命中不计数）
  }

  static async create(cfg) {
    const store = new WhitelistStore(cfg);
    if (store.crlEnvelope) {
      await store.applyCrl(store.crlEnvelope, { initial: true });
    }
    return store;
  }

  get crl() {
    return this.crlEnvelope?.crl ?? null;
  }

  get crlVersion() {
    return this.crl?.version ?? null;
  }

  get packageCount() {
    return this.packages.size;
  }

  get signatureVerifyCalls() {
    return this._verifyCalls;
  }

  getPackage(packageId) {
    return this.packages.get(packageId) ?? null;
  }

  listPackages() {
    return [...this.packages.values()];
  }

  setActiveVersion(version) {
    this.activeVersion = version ?? null;
  }

  // 热替换/增补包（白名单换版）。
  upsertPackage(artifact) {
    this.packages.set(artifact.id, artifact);
  }

  replacePackages(artifacts) {
    this.packages = new Map(artifacts.map((p) => [p.id, p]));
  }

  // 推送新撤销表：必须通过根签名；通过后实时生效，旧包签名缓存不受影响。
  async applyCrl(envelope, opts = {}) {
    if (!envelope || !envelope.crl || typeof envelope.sig !== 'string') {
      throw new GateError(CODE.CRL_MALFORMED);
    }
    const ok = await verifyCanonical(this.rootPublicKey, envelope.crl, envelope.sig);
    if (!ok) throw new GateError(CODE.CRL_BAD_SIGNATURE, { version: envelope.crl.version });
    this.crlEnvelope = envelope;
    this._crlVerified = true;
    return { ok: true, version: envelope.crl.version, revoked: envelope.crl.revoked.length, initial: !!opts.initial };
  }

  async _issuerPublicKey(credential) {
    const key = `${credential.issuerId}#${credential.serial}`;
    const cached = this._issuerKeyCache.get(key);
    if (cached) return cached;
    const imported = await importPublicJwk(credential.publicJwk);
    this._issuerKeyCache.set(key, imported);
    return imported;
  }

  // 校验发行凭证：根签名 + 有效期。结果按凭证内容摘要缓存。
  async _checkCredential(credential) {
    if (!credential || !credential.publicJwk || typeof credential.rootSig !== 'string') {
      return { ok: false, code: CODE.CRED_MALFORMED };
    }
    const body = { ...credential };
    delete body.rootSig;
    const cacheKey = await sha256Hex(
      new TextEncoder().encode(JSON.stringify(body)), // 仅做缓存键，不参与签名
    );
    const cached = this._credCache.get(cacheKey);
    if (cached) return cached;

    const sigOk = await verifyCanonical(this.rootPublicKey, body, credential.rootSig);
    if (!sigOk) {
      const r = { ok: false, code: CODE.CRED_BAD_SIGNATURE };
      this._credCache.set(cacheKey, r);
      return r;
    }
    const t = this.now();
    if (typeof credential.validFrom === 'number' && t < credential.validFrom) {
      const r = { ok: false, code: CODE.CRED_WINDOW };
      this._credCache.set(cacheKey, r);
      return r;
    }
    if (typeof credential.validTo === 'number' && t > credential.validTo) {
      const r = { ok: false, code: CODE.CRED_WINDOW };
      this._credCache.set(cacheKey, r);
      return r;
    }
    const r = { ok: true };
    this._credCache.set(cacheKey, r);
    return r;
  }

  /**
   * 核验单个票包产物（检票当下按需调用；缓存密码学结果，策略实时判定）。
   */
  async verifyArtifact(artifact, opts = {}) {
    const t0 = performance.now();
    if (!artifact || !(artifact.bytes instanceof Uint8Array)) {
      return deny({ code: CODE.PKG_MALFORMED, packageId: artifact?.id ?? null, totalMs: elapsed(t0) });
    }
    const fileDigest = artifact.sha256 ?? (await sha256Hex(artifact.bytes));
    let envelope;
    try {
      envelope = JSON.parse(new TextDecoder().decode(artifact.bytes));
    } catch {
      return deny({ code: CODE.PKG_MALFORMED, packageId: artifact.id, totalMs: elapsed(t0), checks: { parse: false } });
    }
    const { payload, credential, sig } = envelope ?? {};
    if (!payload || !credential || typeof sig !== 'string' || !payload.packageId) {
      return deny({ code: CODE.PKG_MALFORMED, packageId: artifact.id, totalMs: elapsed(t0), checks: { structure: false } });
    }

    const base = {
      packageId: payload.packageId,
      fileName: artifact.fileName ?? null,
      planKind: artifact.kind ?? null,
      hallId: payload.hallId ?? artifact.hallId ?? null,
      hallName: payload.hallName ?? null,
      sessionId: payload.sessionId ?? null,
      issuerId: payload.issuerId ?? credential.issuerId ?? artifact.claimedIssuerId ?? null,
      issuerName: credential.name ?? this.issuerNames[payload.issuerId] ?? null,
      whitelistVersion: payload.whitelistVersion ?? null,
      tickets: Array.isArray(payload.tickets) ? payload.tickets : null,
      at: this.now(),
      fileDigest,
    };

    // 1) 发行凭证链（根签名 + 凭证窗口），缓存。
    const credStart = performance.now();
    const credCheck = await this._checkCredential(credential);
    const credMs = elapsed(credStart);
    if (!credCheck.ok) {
      return {
        ...deny({
          ...base,
          code: credCheck.code,
          details: { issuerId: base.issuerId, serial: credential.serial ?? null },
          checks: { credentialSignature: false, credentialWindow: credCheck.code !== CODE.CRED_BAD_SIGNATURE },
          cryptoMs: credMs,
          totalMs: elapsed(t0),
        }),
        publicMessage: publicMessage(credCheck.code),
      };
    }

    // 2) 票包载荷签名（单字节改动在此被拦），按文件摘要缓存。
    const sigStart = performance.now();
    let sigOk;
    let cached = false;
    if (this._sigCache.has(fileDigest)) {
      sigOk = this._sigCache.get(fileDigest);
      cached = true;
    } else {
      this._verifyCalls++;
      const issuerKey = await this._issuerPublicKey(credential);
      sigOk = await verifyCanonical(issuerKey, payload, sig);
      this._sigCache.set(fileDigest, sigOk);
    }
    const sigMs = elapsed(sigStart);
    if (!sigOk) {
      return {
        ...deny({
          ...base,
          code: CODE.SIG_INVALID,
          details: { tamper: artifact.tamper ?? null },
          checks: { credentialSignature: true, packageSignature: false },
          cached,
          cryptoMs: credMs + sigMs,
          totalMs: elapsed(t0),
        }),
        publicMessage: publicMessage(CODE.SIG_INVALID),
      };
    }

    // 3) 撤销表实时比对（每次判定都读当前快照；换表立即生效）。
    const crl = this.crl;
    if (!crl) {
      return {
        ...deny({
          ...base,
          code: CODE.CRL_MALFORMED,
          checks: { credentialSignature: true, packageSignature: true, crl: false },
          cached,
          cryptoMs: credMs + sigMs,
          totalMs: elapsed(t0),
        }),
        publicMessage: publicMessage(CODE.CRL_MALFORMED),
      };
    }
    const revoked = (crl.revoked ?? []).find(
      (r) => r.issuerId === credential.issuerId || (credential.serial && r.serial === credential.serial),
    );
    if (revoked) {
      return {
        ...deny({
          ...base,
          code: CODE.ISSUER_REVOKED,
          details: {
            revokedIssuerId: revoked.issuerId,
            serial: revoked.serial ?? credential.serial ?? null,
            reason: revoked.reason ?? null,
            revokedAt: revoked.revokedAt ?? null,
            crlVersion: crl.version,
          },
          checks: { credentialSignature: true, packageSignature: true, crl: true, issuerNotRevoked: false },
          cached,
          cryptoMs: credMs + sigMs,
          totalMs: elapsed(t0),
        }),
        publicMessage: publicMessage(CODE.ISSUER_REVOKED),
      };
    }

    // 4) 场次在期窗口。
    const t = this.now();
    const inPeriod = t >= payload.validFrom && t <= payload.validTo;
    if (!inPeriod) {
      return {
        ...deny({
          ...base,
          code: CODE.SESSION_NOT_IN_PERIOD,
          details: { validFrom: payload.validFrom, validTo: payload.validTo, now: t },
          checks: { credentialSignature: true, packageSignature: true, crl: true, period: false },
          cached,
          cryptoMs: credMs + sigMs,
          totalMs: elapsed(t0),
        }),
        publicMessage: publicMessage(CODE.SESSION_NOT_IN_PERIOD),
      };
    }

    // 5) 白名单版本策略（消费滞旧拦截）。
    if (opts.enforceVersion !== false && this.activeVersion && payload.whitelistVersion !== this.activeVersion) {
      return {
        ...deny({
          ...base,
          code: CODE.WL_VERSION_STALE,
          details: { packageVersion: payload.whitelistVersion, activeVersion: this.activeVersion },
          checks: { credentialSignature: true, packageSignature: true, crl: true, period: true, version: false },
          cached,
          cryptoMs: credMs + sigMs,
          totalMs: elapsed(t0),
        }),
        publicMessage: publicMessage(CODE.WL_VERSION_STALE),
      };
    }

    return {
      ok: true,
      code: CODE.OK,
      publicMessage: publicMessage(CODE.OK),
      ...base,
      checks: { credentialSignature: true, packageSignature: true, crl: true, issuerNotRevoked: true, period: true, version: true },
      cached,
      cryptoMs: credMs + sigMs,
      totalMs: elapsed(t0),
    };
  }

  /**
   * 批量预验：有界并发池；onEach 可驱动进度；yieldEvery 时周期性让出事件循环。
   */
  async verifyAll(artifacts, options = {}) {
    const list = artifacts ?? this.listPackages();
    const concurrency = Math.max(1, options.concurrency ?? 8);
    const yieldEvery = options.yieldEvery ?? 0;
    const results = new Array(list.length);
    let cursor = 0;
    let done = 0;
    const worker = async () => {
      while (cursor < list.length) {
        const i = cursor++;
        const result = await this.verifyArtifact(list[i], options.verifyOptions ?? {});
        results[i] = result;
        done++;
        options.onEach?.(result, i, done, list.length);
        if (yieldEvery > 0 && done % yieldEvery === 0) {
          await new Promise((r) => setTimeout(r, 0));
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, list.length) }, worker));
    return results;
  }
}

function elapsed(t0) {
  return Number((performance.now() - t0).toFixed(3));
}

// 汇总分类，供面板与测试断言。
export function summarize(results) {
  const byCode = {};
  const byPlanKind = {};
  for (const r of results) {
    byCode[r.code] = (byCode[r.code] ?? 0) + 1;
    const k = r.planKind ?? 'unknown';
    byPlanKind[k] = byPlanKind[k] ?? { total: 0, ok: 0, denied: 0, codes: {} };
    byPlanKind[k].total++;
    if (r.ok) byPlanKind[k].ok++;
    else {
      byPlanKind[k].denied++;
      byPlanKind[k].codes[r.code] = (byPlanKind[k].codes[r.code] ?? 0) + 1;
    }
  }
  return { total: results.length, ok: results.filter((r) => r.ok).length, denied: results.filter((r) => !r.ok).length, byCode, byPlanKind };
}
