// 启动现场派生（on-site derivation）：
//   根密钥对 / 发行号密钥对 / 发行凭证 / 撤销表（两版）/ 40 份票包
// 全部在调用进程内存中即时生成；私钥只在派生闭包内用于签名，
// 返回的 PublicRuntime 只含公钥与公开数据，绝不写入代码树或缓存文件。
//
// 篡改包的构造严格模拟攻击：对“正确签名后的规范包文件字节”翻转恰好 1 个
// ASCII 字节（首张票号末位数字），签名保持原样 -> 验签必然失败，且与
// 完好文件恰好相差 1 字节（evidence.diffBytes === 1）。

import {
  generateEcdsaKeyPair,
  exportPublicJwk,
  signCanonical,
  sha256Hex,
} from './crypto.js';
import { canonicalBytes, bytesToBase64Url, bytesToHex } from './encoding.js';
import {
  VENUE,
  ISSUERS,
  REVOKED_ISSUER_IDS,
  WL_VERSION,
  WL_VERSION_V2,
  CRL_VERSION,
  CRL_VERSION_V2,
  PACKAGE_PLAN,
  buildPayload,
} from './plan.js';

function b64u(bytes) {
  return bytesToBase64Url(bytes);
}

// 构造一份“发行凭证”（根密钥对发行号公钥的签名证书）。
async function makeCredential(rootKeyPair, issuer, now) {
  const issuerKeyPair = await generateEcdsaKeyPair();
  const publicJwk = await exportPublicJwk(issuerKeyPair.publicKey);
  const credentialBody = {
    format: 'echo-issuer-credential/1',
    issuerId: issuer.issuerId,
    name: issuer.name,
    kid: `KID-${issuer.issuerId}`,
    serial: `CRT-${issuer.issuerId}-2026`,
    publicJwk,
    scope: ['concert-whitelist'],
    issuedAt: now - 30 * 24 * 60 * 60 * 1000,
    validFrom: now - 30 * 24 * 60 * 60 * 1000,
    validTo: now + 365 * 24 * 60 * 60 * 1000,
    rootId: VENUE.trustAnchor,
  };
  const rootSig = await signCanonical(rootKeyPair.privateKey, credentialBody);
  return {
    issuerId: issuer.issuerId,
    name: issuer.name,
    keyPair: issuerKeyPair, // 仅派生期间持有
    publicJwk,
    credential: { ...credentialBody, rootSig },
  };
}

// 构造一版签名撤销表。revoked: [{issuerId, serial, reason, revokedAt}]
async function makeCrl(rootKeyPair, version, revokedEntries, now) {
  const crlBody = {
    format: 'echo-revocation-list/1',
    version,
    rootId: VENUE.trustAnchor,
    issuedAt: now - 60 * 60 * 1000,
    nextUpdate: now + 6 * 60 * 60 * 1000,
    revoked: revokedEntries,
  };
  const sig = await signCanonical(rootKeyPair.privateKey, crlBody);
  return { crl: crlBody, sig, envelope: { ...crlBody, sig } };
}

function revokedEntryFor(issuer, now) {
  return {
    issuerId: issuer.issuerId,
    serial: `CRT-${issuer.issuerId}-2026`,
    reason: issuer.revokeReason ?? '发行资质吊销',
    revokedAt: now - 5 * 24 * 60 * 60 * 1000,
  };
}

// 对规范包文件做恰好一个字节的翻转（目标：首张票号字符串末位）。
function flipOneByte(fileBytes, payload) {
  const firstTicketId = payload.tickets[0].ticketId;
  const idBytes = new TextEncoder().encode(firstTicketId);
  const idx = indexOfBytes(fileBytes, idBytes);
  if (idx < 0) throw new Error('tamper target not found');
  const offset = idx + idBytes.length - 1; // 票号末位（ASCII 数字）
  const before = fileBytes[offset];
  const mutated = before ^ 0x01; // 数字相邻互变：'0'<->'1'、'2'<->'3' ...
  const tampered = fileBytes.slice();
  tampered[offset] = mutated;
  return { bytes: tampered, offset, before, after: mutated, diffBytes: countDiff(fileBytes, tampered) };
}

function indexOfBytes(haystack, needle) {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function countDiff(a, b) {
  if (a.length !== b.length) return Math.abs(a.length - b.length);
  let n = 0;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) n++;
  return n;
}

/**
 * 现场派生整套离线运行时。
 * @param {object} [opts]
 * @param {number} [opts.now] 固定时钟（测试可注入），默认 Date.now()
 * @param {boolean} [opts.includeRollover] 是否额外派生 v2 换版样例包
 */
export async function deriveRuntime(opts = {}) {
  const now = opts.now ?? Date.now();

  // 1) 根信任密钥对（根私钥仅存在于本次派生闭包，用它签凭证与撤销表）。
  const rootKeyPair = await generateEcdsaKeyPair();
  const rootPublicJwk = await exportPublicJwk(rootKeyPair.publicKey);

  // 2) 四个发行号密钥与凭证。
  const issuers = [];
  for (const spec of ISSUERS) {
    issuers.push(await makeCredential(rootKeyPair, spec, now));
  }
  const issuerByTx = Object.fromEntries(issuers.map((x) => [x.issuerId, x]));

  // 3) 撤销表 v1：只撤 ISS-909；v2 额外追加撤销 ISS-101（用于实时鲜度演示）。
  const crlV1 = await makeCrl(
    rootKeyPair,
    CRL_VERSION,
    REVOKED_ISSUER_IDS.map((id) => revokedEntryFor(ISSUERS.find((i) => i.issuerId === id), now)),
    now,
  );
  const crlV2 = await makeCrl(rootKeyPair, CRL_VERSION_V2, [
    ...crlV1.crl.revoked,
    revokedEntryFor(ISSUERS.find((i) => i.issuerId === 'ISS-101'), now),
  ], now);
  // 撤销表信封统一为 { crl: 撤销表体, sig: 根签名 }，与核验器契约一致。
  const crlEnvelopeV1 = { crl: crlV1.crl, sig: crlV1.sig };
  const crlEnvelopeV2 = { crl: crlV2.crl, sig: crlV2.sig };

  // 4) 四十份票包。
  const packages = [];
  const tamperEvidence = [];
  for (const planEntry of PACKAGE_PLAN) {
    const issuer = issuerByTx[planEntry.issuerId];
    const payload = buildPayload(planEntry, now, WL_VERSION);
    const sig = await signCanonical(issuer.keyPair.privateKey, payload);
    const envelope = {
      format: 'echo-whitelist-package/1',
      packageId: planEntry.packageId,
      payload,
      credential: issuer.credential,
      sig,
    };
    const goodBytes = canonicalBytes(envelope);

    let artifactBytes = goodBytes;
    let tamper = null;
    if (planEntry.kind === 'tampered') {
      const flipped = flipOneByte(goodBytes, payload);
      artifactBytes = flipped.bytes;
      tamper = {
        packageId: planEntry.packageId,
        offset: flipped.offset,
        byteBefore: bytesToHex(Uint8Array.of(flipped.before)),
        byteAfter: bytesToHex(Uint8Array.of(flipped.after)),
        charBefore: String.fromCharCode(flipped.before),
        charAfter: String.fromCharCode(flipped.after),
        diffBytes: flipped.diffBytes,
      };
      tamperEvidence.push(tamper);
    }

    const sha = await sha256Hex(artifactBytes);
    packages.push({
      id: planEntry.packageId,
      n: planEntry.n,
      kind: planEntry.kind,
      hallId: planEntry.hallId,
      claimedIssuerId: planEntry.issuerId,
      fileName: `${planEntry.packageId}.whitelist.json`,
      bytes: artifactBytes,
      sha256: sha,
      tamper,
    });
  }

  // 5) 白名单换版 v2 样例：把 H01 的 PKG-001 与邻厅 H02 的 PKG-009 以
  //    同一发行号重签、版本号升到 v2（用于“清单换版落账 / 消费滞旧”演练）。
  let rolloverResult = null;
  if (opts.includeRollover !== false) {
    const rolloverPackages = [];
    for (const n of [1, 9]) {
      const planEntry = PACKAGE_PLAN[n - 1];
      const issuer = issuerByTx[planEntry.issuerId];
      const payloadV2 = buildPayload(planEntry, now, WL_VERSION_V2);
      const sigV2 = await signCanonical(issuer.keyPair.privateKey, payloadV2);
      const envelopeV2 = {
        format: 'echo-whitelist-package/1',
        packageId: planEntry.packageId,
        payload: payloadV2,
        credential: issuer.credential,
        sig: sigV2,
      };
      const bytesV2 = canonicalBytes(envelopeV2);
      rolloverPackages.push({
        id: planEntry.packageId,
        n,
        kind: 'valid-v2',
        hallId: planEntry.hallId,
        claimedIssuerId: planEntry.issuerId,
        fileName: `${planEntry.packageId}.whitelist.v2.json`,
        bytes: bytesV2,
        sha256: await sha256Hex(bytesV2),
        tamper: null,
        version: WL_VERSION_V2,
      });
    }
    // 用根私钥再签一份 v2 白名单版本清单（版本公告），证明换版由发行侧签名发布。
    const versionManifestBody = {
      format: 'echo-whitelist-version/1',
      version: WL_VERSION_V2,
      previousVersion: WL_VERSION,
      rootId: VENUE.trustAnchor,
      publishedAt: now + 10 * 60 * 1000,
      packageIds: rolloverPackages.map((p) => p.id),
      note: '换版样例：仅 PKG-001 / PKG-009 重签升版',
    };
    const versionManifest = {
      ...versionManifestBody,
      rootSig: await signCanonical(rootKeyPair.privateKey, versionManifestBody),
    };
    rolloverResult = { version: WL_VERSION_V2, manifest: versionManifest, packages: rolloverPackages };
  }

  // 剥离私钥：返回给终端/面板/闸机的公开运行时。
  return Object.freeze({
    derivedAt: now,
    root: Object.freeze({
      trustAnchor: VENUE.trustAnchor,
      publicJwk: rootPublicJwk,
    }),
    issuers: Object.freeze(
      issuers.map((x) =>
        Object.freeze({
          issuerId: x.issuerId,
          name: x.name,
          publicJwk: x.publicJwk,
          credential: x.credential,
        }),
      ),
    ),
    crlVersions: Object.freeze([crlEnvelopeV1, crlEnvelopeV2]),
    crl: crlEnvelopeV1, // 当前生效撤销表（现场默认 v1）
    packages: Object.freeze(packages),
    tamperEvidence: Object.freeze(tamperEvidence),
    rollover: rolloverResult ?? null,
    // 仅供同进程测试/运维模拟“推送新撤销表”时复用的签名能力闭包；
    // 不序列化、不进 DOM、不进编译件。浏览器演示直接切换预置 crlVersions。
    _provisioner: Object.freeze({
      signCrl: async (version, revokedEntries, at = Date.now()) => {
        const x = await makeCrl(rootKeyPair, version, revokedEntries, at);
        return { crl: x.crl, sig: x.sig };
      },
      signPayloadWithIssuer: async (issuerId, payload) => {
        const issuer = issuerByTx[issuerId];
        if (!issuer) throw new Error('unknown issuer ' + issuerId);
        return signCanonical(issuer.keyPair.privateKey, payload);
      },
    }),
  });
}

export { b64u };
