// 结构化拒码：运维诊断面板只认这些稳定码；公开屏只拿到面向观众的安全文案。
// 任何分支都不允许把 Error.message / stack / 绝对路径透出到公开视图。

export const CODE = Object.freeze({
  OK: 'OK_ADMIT',

  // 票包形态 / 密码学
  PKG_MALFORMED: 'E_PKG_MALFORMED',          // 不是合法 JSON / 结构缺字段
  SIG_INVALID: 'E_SIG_INVALID',              // 载荷单字节改动 -> 签名不匹配
  CRED_MALFORMED: 'E_CRED_MALFORMED',
  CRED_BAD_SIGNATURE: 'E_CRED_SIGNATURE',    // 发行凭证根签名失效
  CRED_WINDOW: 'E_CRED_WINDOW',              // 发行凭证不在有效期
  CRL_MALFORMED: 'E_CRL_MALFORMED',
  CRL_BAD_SIGNATURE: 'E_CRL_SIGNATURE',      // 撤销表本身签名失效
  ISSUER_REVOKED: 'E_ISSUER_REVOKED',        // 发行号已在撤销表（明列发行号）
  SESSION_NOT_IN_PERIOD: 'E_SESSION_PERIOD', // 场次不在在期窗口
  WL_VERSION_STALE: 'E_WL_VERSION_STALE',    // 消费滞旧：包版本落后当前同步版
  PKG_NOT_SYNCED: 'E_PKG_NOT_SYNCED',        // 当前白名单快照里没有该包

  // 闸机物理/业务
  HALL_UNKNOWN: 'E_HALL_UNKNOWN',
  GATE_STOP_LOCK: 'E_GATE_STOP_LOCK',       // 应急止闸锁合上
  HALL_FULL: 'E_HALL_CAPACITY',             // 厅内实时容量红线
  TICKET_UNKNOWN: 'E_TICKET_UNKNOWN',        // 票号不属于该白名单包
  TICKET_CONSUMED: 'E_TICKET_CONSUMED',      // 已核销旧票重放（消费滞旧）

  LEDGER_TAMPERED: 'E_LEDGER_TAMPERED',
  INTERNAL: 'E_INTERNAL',
});

// 公开检票屏文案：不含拒码、发行号、路径、栈。
const PUBLIC_MESSAGE = Object.freeze({
  [CODE.OK]: '核验通过，请按指引入场',
  [CODE.PKG_MALFORMED]: '票券信息无法读取，请前往人工服务台',
  [CODE.SIG_INVALID]: '票券核验未通过，请前往人工服务台',
  [CODE.CRED_MALFORMED]: '票券核验未通过，请前往人工服务台',
  [CODE.CRED_BAD_SIGNATURE]: '票券核验未通过，请前往人工服务台',
  [CODE.CRED_WINDOW]: '票券核验未通过，请前往人工服务台',
  [CODE.CRL_MALFORMED]: '检票系统暂时无法核验，请联系工作人员',
  [CODE.CRL_BAD_SIGNATURE]: '检票系统暂时无法核验，请联系工作人员',
  [CODE.ISSUER_REVOKED]: '票券核验未通过，请前往人工服务台',
  [CODE.SESSION_NOT_IN_PERIOD]: '该场次不在检票时段内，请咨询现场工作人员',
  [CODE.WL_VERSION_STALE]: '票券清单需要更新，请联系现场工作人员',
  [CODE.PKG_NOT_SYNCED]: '票券信息未同步，请前往人工服务台',
  [CODE.HALL_UNKNOWN]: '场地信息异常，请联系工作人员',
  [CODE.GATE_STOP_LOCK]: '该通道已临时关闭，请前往相邻通道',
  [CODE.HALL_FULL]: '本厅已达实时容量，请改往相邻厅或稍后入场',
  [CODE.TICKET_UNKNOWN]: '票券不在本场名单内，请前往人工服务台',
  [CODE.TICKET_CONSUMED]: '该票已核验使用，请勿重复通行',
  [CODE.LEDGER_TAMPERED]: '流水校验异常，请联系运维',
  [CODE.INTERNAL]: '检票系统繁忙，请稍后再试或联系工作人员',
});

export function publicMessage(code) {
  return PUBLIC_MESSAGE[code] ?? PUBLIC_MESSAGE[CODE.INTERNAL];
}

// 运维面板的中文说明（可含结构化细节，但仍不包含堆栈/路径）。
const OPS_LABEL = Object.freeze({
  [CODE.OK]: '放行',
  [CODE.PKG_MALFORMED]: '票包损坏：JSON/结构不合法',
  [CODE.SIG_INVALID]: '篡改拦截：载荷签名校验失败（单字节改动即拦）',
  [CODE.CRED_MALFORMED]: '发行凭证结构损坏',
  [CODE.CRED_BAD_SIGNATURE]: '发行凭证根签名校验失败',
  [CODE.CRED_WINDOW]: '发行凭证超出有效期',
  [CODE.CRL_MALFORMED]: '撤销表结构损坏',
  [CODE.CRL_BAD_SIGNATURE]: '撤销表根签名校验失败',
  [CODE.ISSUER_REVOKED]: '发行号已撤销',
  [CODE.SESSION_NOT_IN_PERIOD]: '场次超出在期窗口',
  [CODE.WL_VERSION_STALE]: '白名单版本滞旧',
  [CODE.PKG_NOT_SYNCED]: '包不在当前白名单快照',
  [CODE.HALL_UNKNOWN]: '厅号未配置',
  [CODE.GATE_STOP_LOCK]: '应急止闸锁闭合',
  [CODE.HALL_FULL]: '厅内人数触及容量红线',
  [CODE.TICKET_UNKNOWN]: '票号不在包内',
  [CODE.TICKET_CONSUMED]: '票已消费（重放拦截）',
  [CODE.LEDGER_TAMPERED]: '历史流水哈希链断裂',
  [CODE.INTERNAL]: '内部异常',
});

export function opsLabel(code) {
  return OPS_LABEL[code] ?? code;
}

// 把任意未知异常收敛成结构化结果，绝不让 stack / 内部路径流向 UI。
export function safeCodeForError(err) {
  if (err && typeof err === 'object' && typeof err.code === 'string' && CODE[err.code]) {
    return err.code;
  }
  return CODE.INTERNAL;
}

export class GateError extends Error {
  constructor(code, detail = {}) {
    super(opsLabel(code));
    this.name = 'GateError';
    this.code = code;
    this.detail = detail;
  }
}
