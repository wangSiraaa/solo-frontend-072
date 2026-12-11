// 场景剧本（代码即规格，不含任何密钥/签名/缓存）：
//  5 个厅、4 个发行号；40 份多厅白名单包 = 28 完好在期 + 6 单字节篡改 + 6 已撤发行号。
// 发行号 ISS-909 早在撤销表中，其凭证由根密钥签名链合法但发行号已吊销。

export const VENUE = Object.freeze({
  name: '回响地下音乐厅',
  city: '地下一层 · 弱网场馆',
  trustAnchor: 'ECHO-ROOT-01',
});

// 容量红线为“厅内实时人数”上限；初始在场人数可由放行台/测试设定。
export const HALLS = Object.freeze([
  { hallId: 'H01', name: '星海主厅', short: '主厅', capacity: 600, gates: ['G01-A', 'G01-B'] },
  { hallId: 'H02', name: '萤火邻厅', short: '邻厅', capacity: 80, gates: ['G02-A'] },
  { hallId: 'H03', name: '回声中厅', short: '中厅', capacity: 240, gates: ['G03-A'] },
  { hallId: 'H04', name: '穹顶小厅', short: '穹顶厅', capacity: 120, gates: ['G04-A'] },
  { hallId: 'H05', name: 'B1 地下剧场', short: '地下剧场', capacity: 60, gates: ['G05-A'] },
]);

export const HALL_BY_ID = Object.freeze(Object.fromEntries(HALLS.map((h) => [h.hallId, h])));

export const ISSUERS = Object.freeze([
  { issuerId: 'ISS-101', name: '星海发行号', active: true },
  { issuerId: 'ISS-202', name: '萤火邻厅发行号', active: true },
  { issuerId: 'ISS-303', name: '穹顶 Pulse 发行号', active: true },
  { issuerId: 'ISS-909', name: '旧典发行号', active: false, revoked: true, revokeReason: '发行资质吊销（彩排前已撤销）' },
]);

export const ISSUER_BY_ID = Object.freeze(Object.fromEntries(ISSUERS.map((i) => [i.issuerId, i])));

export const REVOKED_ISSUER_IDS = Object.freeze(['ISS-909']);

export const WL_VERSION = 'WL-20261210-v1';
export const WL_VERSION_V2 = 'WL-20261210-v2';
export const CRL_VERSION = 'CRL-20261210-v1';
export const CRL_VERSION_V2 = 'CRL-20261210-v2';

// 每个厅在 1..40 编号中的包区间与默认有效发行号。
const HALL_RANGE = [
  { hallId: 'H01', from: 1, to: 8, defaultIssuer: 'ISS-101' },
  { hallId: 'H02', from: 9, to: 16, defaultIssuer: 'ISS-202' },
  { hallId: 'H03', from: 17, to: 24, defaultIssuer: 'ISS-101' },
  { hallId: 'H04', from: 25, to: 32, defaultIssuer: 'ISS-303' },
  { hallId: 'H05', from: 33, to: 40, defaultIssuer: 'ISS-202' },
];

// 异常包精确索引（1-based）：
//  revoked：已撤发行号 ISS-909 签出（6 份，分散到各厅，含邻厅 H02/H05）
//  tampered：完好签名包被改掉清单里恰好一个字节（6 份）
const SPECIAL = Object.freeze({
  6: { kind: 'revoked', issuerId: 'ISS-909' },
  8: { kind: 'tampered' },
  13: { kind: 'revoked', issuerId: 'ISS-909' },
  14: { kind: 'tampered' },
  21: { kind: 'tampered' },
  22: { kind: 'revoked', issuerId: 'ISS-909' },
  24: { kind: 'tampered' },
  29: { kind: 'tampered' },
  30: { kind: 'revoked', issuerId: 'ISS-909' },
  33: { kind: 'revoked', issuerId: 'ISS-909' },
  38: { kind: 'tampered' },
  39: { kind: 'revoked', issuerId: 'ISS-909' },
});

function hallForN(n) {
  return HALL_RANGE.find((r) => n >= r.from && n <= r.to);
}

export const PACKAGE_PLAN = Object.freeze(
  Array.from({ length: 40 }, (_, i) => {
    const n = i + 1;
    const range = hallForN(n);
    const special = SPECIAL[n];
    const kind = special?.kind ?? 'valid';
    const issuerId = special?.issuerId ?? range.defaultIssuer;
    return Object.freeze({
      n,
      packageId: `PKG-${String(n).padStart(3, '0')}`,
      hallId: range.hallId,
      issuerId,
      kind, // 'valid' | 'tampered' | 'revoked'
    });
  }),
);

export const PLAN_COUNTS = Object.freeze(
  PACKAGE_PLAN.reduce((acc, p) => {
    acc[p.kind] = (acc[p.kind] ?? 0) + 1;
    return acc;
  }, {}),
);

export const TICKETS_PER_PACKAGE = 6;

// 构造某包的确定性业务载荷（时间窗口相对现场派生时刻，保证“完好在期”可复测）。
export function buildPayload(planEntry, nowMs, version = WL_VERSION) {
  const hall = HALL_BY_ID[planEntry.hallId];
  const slot = (planEntry.n % 6) * 60 * 60 * 1000; // 场次错开 1 小时
  const sessionStart = nowMs + 2 * 60 * 60 * 1000 + slot;
  return {
    format: 'echo-concert-whitelist/1',
    schema: 1,
    packageId: planEntry.packageId,
    whitelistVersion: version,
    venue: VENUE.name,
    hallId: hall.hallId,
    hallName: hall.name,
    sessionId: `SES-${planEntry.hallId}-${String(planEntry.n).padStart(3, '0')}`,
    sessionTitle: `${hall.name} · 夜场音乐会`,
    sessionStart,
    validFrom: nowMs - 60 * 60 * 1000,
    validTo: nowMs + 12 * 60 * 60 * 1000,
    issuerId: planEntry.issuerId,
    issuedAt: nowMs - planEntry.n * 1000,
    tickets: Array.from({ length: TICKETS_PER_PACKAGE }, (_, i) => {
      const seatNo = i + 1;
      const row = String.fromCharCode(65 + (i % 4));
      return {
        ticketId: `T-${planEntry.hallId}-${String(planEntry.n).padStart(3, '0')}-${String(seatNo).padStart(3, '0')}`,
        zone: i < 2 ? 'VIP' : 'STANDARD',
        seat: `${row}-${String(seatNo * 3).padStart(2, '0')}`,
      };
    }),
  };
}
