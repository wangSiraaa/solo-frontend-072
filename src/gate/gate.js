// 场馆入场闸机放行台（员工设备）：
// 复用与公开屏完全相同的离线核验核心；在验签结论之上叠加
// 应急止闸锁、厅内容量红线、票一次性消费与版本落账。
// 本界面允许展示结构化拒码与发行号（运维/闸机职责），但不输出堆栈或源路径。

import { deriveRuntime } from '../core/derive.js';
import { WhitelistStore } from '../core/verifier.js';
import { GateConsole } from '../core/gate.js';
import { Ledger } from '../core/ledger.js';
import { importPublicJwk } from '../core/crypto.js';
import { CODE, opsLabel } from '../core/codes.js';
import { HALLS, HALL_BY_ID, WL_VERSION, WL_VERSION_V2 } from '../core/plan.js';

const LEDGER_KEY = 'echo-gate-ledger-v1';

const $ = (id) => document.getElementById(id);

const els = {
  wlVersion: $('g-wl-version'),
  crlVersion: $('g-crl-version'),
  ledgerBadge: $('g-ledger-badge'),
  masterBtn: $('master-stop-btn'),
  masterText: $('master-stop-text'),
  hallCards: $('hall-cards'),
  rolloverBtn: $('rollover-btn'),
  crlV2Btn: $('crl-v2-btn'),
  crlV1Btn: $('crl-v1-btn'),
  pkgSelect: $('g-package-select'),
  ticketSelect: $('g-ticket-select'),
  gateId: $('g-gate-id'),
  admitBtn: $('g-admit-btn'),
  result: $('g-result'),
  decision: $('g-result-decision'),
  code: $('g-result-code'),
  grid: $('g-result-grid'),
  chainStatus: $('chain-status'),
  ledgerBody: $('ledger-body'),
  ledgerPersist: $('ledger-persist'),
  verifyBtn: $('ledger-verify'),
  sealBtn: $('ledger-seal'),
  refreshBtn: $('ledger-refresh'),
  toast: $('g-toast'),
};

let runtime = null;
let rootPublicKey = null;
let store = null;
let ledger = null;
let gate = null;
let toastTimer = null;

function toast(message, kind = '') {
  els.toast.textContent = message;
  els.toast.className = `g-toast show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { els.toast.className = 'g-toast'; }, 2600);
}

function persistLedger() {
  try {
    localStorage.setItem(LEDGER_KEY, JSON.stringify(ledger.toJSON()));
    els.ledgerPersist.textContent = `流水已持久化到本台浏览器（${ledger.length} 条，哈希链保护）；重启自动验链恢复。`;
  } catch {
    els.ledgerPersist.textContent = '当前浏览器禁止本地存储：流水仅保留在内存，请勿刷新。';
  }
}

async function loadLedger() {
  try {
    const raw = localStorage.getItem(LEDGER_KEY);
    if (!raw) return new Ledger();
    return await Ledger.load(raw); // 篡改/断链会抛 E_LEDGER_TAMPERED
  } catch (err) {
    toast('检测到历史流水被篡改或损坏，已拒绝加载旧流水', 'bad');
    els.ledgerPersist.textContent = `历史流水校验失败（${CODE.LEDGER_TAMPERED}）：为保安全已新建空账本，旧数据保留在存储中待运维处置。`;
    try { localStorage.removeItem(LEDGER_KEY); } catch { /* ignore */ }
    return new Ledger();
  }
}

function decodePayload(artifact) {
  try {
    return JSON.parse(new TextDecoder().decode(artifact.bytes)).payload ?? null;
  } catch {
    return null;
  }
}

function renderBadges() {
  els.wlVersion.textContent = `白名单版本：${store.activeVersion ?? '—'}`;
  els.crlVersion.textContent = `撤销表：${store.crlVersion ?? '—'}（${store.crl?.revoked?.length ?? 0} 撤销）`;
  els.ledgerBadge.textContent = `流水：${ledger.length} 条${ledger.sealed ? ' · 已封存' : ''}`;
}

function renderMaster() {
  const on = gate.masterStop;
  els.masterBtn.setAttribute('aria-pressed', String(on));
  els.masterText.textContent = on ? '全场止闸总锁：已合上（所有通道拦人）' : '全场止闸总锁：断开（正常）';
}

function renderHallCards() {
  els.hallCards.innerHTML = '';
  for (const hall of HALLS) {
    const st = gate.hallState(hall.hallId);
    const card = document.createElement('div');
    card.className = 'hall-card' + (st.masterStop || st.hallStopLocked ? ' is-blocked' : st.full ? ' is-full' : '');
    card.dataset.hall = hall.hallId;

    const badgeClass = st.masterStop || st.hallStopLocked ? 'stop' : st.full ? 'full' : 'ok';
    const badgeText = st.masterStop ? '总锁止闸' : st.hallStopLocked ? '本厅止闸' : st.full ? '已满员' : `可放行 · 余 ${st.remaining}`;

    const line = document.createElement('div');
    line.className = 'hall-line';
    line.innerHTML = `
      <div>
        <div class="hall-name">${hall.hallId} · ${hall.name}</div>
        <div class="hall-sub">容量红线 ${hall.capacity} 人 · 闸机 ${hall.gates.join('/')}</div>
      </div>
      <span class="hall-badge ${badgeClass}" data-hall-badge="${hall.hallId}">${badgeText}</span>`;

    const controls = document.createElement('div');
    controls.className = 'hall-controls';

    const occInput = document.createElement('input');
    occInput.className = 'g-input hall-occupancy';
    occInput.type = 'number';
    occInput.min = '0';
    occInput.max = String(hall.capacity + 50);
    occInput.value = String(st.occupancy);
    occInput.dataset.hallOccInput = hall.hallId;
    occInput.setAttribute('aria-label', `${hall.name} 当前人数`);

    const setBtn = document.createElement('button');
    setBtn.className = 'g-mini-btn';
    setBtn.type = 'button';
    setBtn.textContent = '设人数';
    setBtn.dataset.hallSet = hall.hallId;

    const minusBtn = document.createElement('button');
    minusBtn.className = 'g-mini-btn';
    minusBtn.type = 'button';
    minusBtn.textContent = '−1';
    minusBtn.dataset.hallMinus = hall.hallId;

    const plusBtn = document.createElement('button');
    plusBtn.className = 'g-mini-btn';
    plusBtn.type = 'button';
    plusBtn.textContent = '+1';
    plusBtn.dataset.hallPlus = hall.hallId;

    const stopBtn = document.createElement('button');
    stopBtn.className = 'g-mini-btn' + (st.hallStopLocked ? ' is-active-stop' : '');
    stopBtn.type = 'button';
    stopBtn.textContent = st.hallStopLocked ? '解除止闸' : '合上止闸';
    stopBtn.dataset.hallStop = hall.hallId;
    stopBtn.setAttribute('aria-pressed', String(st.hallStopLocked));

    controls.append(occInput, setBtn, minusBtn, plusBtn, stopBtn);
    card.append(line, controls);
    els.hallCards.appendChild(card);
  }
  renderMaster();
}

function renderPackageSelect(preferId) {
  const prev = preferId ?? els.pkgSelect.value;
  els.pkgSelect.innerHTML = '';
  const groups = new Map(HALLS.map((h) => [h.hallId, []]));
  for (const p of store.listPackages()) {
    (groups.get(p.hallId) ?? []).push(p);
  }
  for (const hall of HALLS) {
    const items = groups.get(hall.hallId) ?? [];
    if (!items.length) continue;
    const og = document.createElement('optgroup');
    og.label = `${hall.hallId} · ${hall.name}`;
    for (const p of items) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `${p.id}　${hall.name}`;
      og.appendChild(opt);
    }
    els.pkgSelect.appendChild(og);
  }
  if (prev && [...els.pkgSelect.options].some((o) => o.value === prev)) els.pkgSelect.value = prev;
  els.pkgSelect.disabled = false;
  renderTicketSelect();
}

function renderTicketSelect(preferTicket) {
  const pkgId = els.pkgSelect.value;
  const artifact = store.getPackage(pkgId);
  const payload = artifact ? decodePayload(artifact) : null;
  const tickets = payload?.tickets ?? [];
  els.ticketSelect.innerHTML = '';
  for (const t of tickets) {
    const opt = document.createElement('option');
    opt.value = t.ticketId;
    opt.textContent = `${t.ticketId} · ${t.zone} · ${t.seat}`;
    els.ticketSelect.appendChild(opt);
  }
  if (preferTicket && [...els.ticketSelect.options].some((o) => o.value === preferTicket)) {
    els.ticketSelect.value = preferTicket;
  }
  els.ticketSelect.disabled = tickets.length === 0;
}

function renderResult(d) {
  els.result.dataset.state = d.allowed ? 'allow' : d.code === CODE.INTERNAL ? 'busy' : 'deny';
  els.decision.textContent = d.allowed ? '放行 · 抬杆' : '拒验 · 闭杆';
  const codeClass = d.code === CODE.OK ? 'ok' : d.code === CODE.ISSUER_REVOKED ? 'rev' : 'bad';
  els.code.className = `code-chip ${codeClass}`;
  els.code.textContent = `${d.code} · ${opsLabel(d.code)}`;

  const rows = [];
  const push = (k, v) => { if (v != null && v !== '') rows.push([k, String(v)]); };
  push('场次编号', d.sessionId);
  push('厅房', d.hallId ? `${d.hallId} ${HALL_BY_ID[d.hallId]?.name ?? ''}` : null);
  push('发行号', d.issuerId ? `${d.issuerId}${d.issuerName ? ' · ' + d.issuerName : ''}` : null);
  push('白名单版本', d.whitelistVersion);
  push('票号 / 座位', d.ticketId ? `${d.ticketId}${d.seat ? ' · ' + d.seat : ''}` : null);
  if (d.allowed && d.hallState) push('厅内人数', `${d.hallState.occupancyAfter ?? d.hallState.occupancy} / ${d.hallState.capacity}`);
  if (!d.allowed && d.details) {
    if (d.details.revokedIssuerId) push('失效发行号', `${d.details.revokedIssuerId}（${d.details.reason ?? '已撤销'}）`);
    if (d.details.occupancy != null) push('容量红线', `${d.details.occupancy} / ${d.details.capacity}`);
    if (d.details.lockScope) push('止闸范围', d.details.lockScope);
    if (d.details.packageVersion || d.details.activeVersion) {
      push('版本滞旧', `${d.details.packageVersion} -> 当前 ${d.details.activeVersion}`);
    }
    if (d.details.firstConsumedSeq) push('首次消费流水', `#${d.details.firstConsumedSeq}`);
  }
  push('流水序号', d.ledgerSeq ? `#${d.ledgerSeq}（哈希 ${String(d.ledgerHash ?? '').slice(0, 12)}…）` : null);
  push('判定耗时', `${d.ms ?? '-'} ms`);

  els.grid.innerHTML = '';
  for (const [k, v] of rows) {
    const div = document.createElement('div');
    const dt = document.createElement('dt');
    dt.textContent = k;
    const dd = document.createElement('dd');
    dd.textContent = v;
    div.append(dt, dd);
    els.grid.appendChild(div);
  }
}

function renderLedger() {
  const entries = ledger.all().slice().reverse();
  els.ledgerBody.innerHTML = '';
  if (!entries.length) {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td colspan="8" class="g-hint">暂无流水。</td>';
    els.ledgerBody.appendChild(tr);
    return;
  }
  for (const e of entries) {
    const tr = document.createElement('tr');
    tr.className = e.type === 'GATE_DECISION'
      ? (e.decision === 'ALLOW' ? 'g-row-allow' : 'g-row-deny')
      : 'g-row-rollover';
    const t = new Date(e.ts).toLocaleTimeString('zh-CN', { hour12: false });
    const decision = e.type === 'GATE_DECISION'
      ? (e.decision === 'ALLOW' ? '放行' : '拒验')
      : (e.type === 'WHITELIST_ROLLOVER' ? '换版' : e.type === 'CRL_ROTATION' ? '撤表' : e.type);
    const pkgTicket = [e.packageId, e.ticketId].filter(Boolean).join('<br>');
    tr.innerHTML = `
      <td>${e.seq}</td>
      <td>${t}</td>
      <td>${decision}</td>
      <td><span class="code-chip ${e.code === CODE.OK ? 'ok' : e.code === CODE.ISSUER_REVOKED ? 'rev' : 'bad'}">${e.code ?? ''}</span></td>
      <td>${e.hallId ?? '—'}</td>
      <td class="wrap">${pkgTicket || '—'}</td>
      <td>${e.whitelistVersion ?? e.toVersion ?? e.version ?? '—'}</td>
      <td class="g-hash" title="${e.hash}">${String(e.hash).slice(0, 12)}</td>`;
    els.ledgerBody.appendChild(tr);
  }
  renderBadges();
}

async function refreshChainStatus() {
  const check = await ledger.verifyChain();
  if (check.ok) {
    els.chainStatus.className = 'g-chain-status ok';
    els.chainStatus.textContent = `哈希链完整：${check.entries} 条记录${check.sealed ? '，历史已封存' : ''}；链头 ${check.headHash.slice(0, 16)}…`;
  } else {
    els.chainStatus.className = 'g-chain-status bad';
    els.chainStatus.textContent = `流水断裂：第 ${check.brokenAt} 条（${check.reason}）→ ${CODE.LEDGER_TAMPERED}`;
  }
  return check;
}

async function runAdmit(overrides = {}) {
  const packageId = overrides.packageId ?? els.pkgSelect.value;
  const ticketId = overrides.ticketId === undefined ? els.ticketSelect.value || null : overrides.ticketId;
  const gateId = els.gateId.value.trim() || 'GATE-CONSOLE-01';
  els.admitBtn.disabled = true;
  els.result.dataset.state = 'busy';
  els.decision.textContent = '核验判定中…';
  els.code.textContent = '…';
  try {
    const d = await gate.admit({ packageId, ticketId, gateId });
    renderResult(d);
    persistLedger();
    renderHallCards();
    renderLedger();
    await refreshChainStatus();
    return d;
  } catch (err) {
    els.result.dataset.state = 'deny';
    els.decision.textContent = '系统异常';
    els.code.className = 'code-chip bad';
    els.code.textContent = CODE.INTERNAL;
    els.grid.innerHTML = '';
    toast('放行判定发生异常，已按安全默认拒绝', 'bad');
    return null;
  } finally {
    els.admitBtn.disabled = false;
  }
}

// 选取某包下一张尚未消费的票（演练按钮用，保证可重复演示放行）。
function freshTicketOf(packageId) {
  const artifact = store.getPackage(packageId);
  const payload = artifact ? decodePayload(artifact) : null;
  const tickets = payload?.tickets ?? [];
  return tickets.find((t) => !gate.consumedTickets.has(t.ticketId))?.ticketId ?? tickets[0]?.ticketId ?? null;
}

function selectPackage(packageId, ticketId) {
  renderPackageSelect(packageId);
  if (ticketId === undefined) ticketId = freshTicketOf(packageId);
  renderTicketSelect(ticketId);
}

async function scenario(kind) {
  switch (kind) {
    case 'valid-h01': {
      gate.setStopLock('H01', false);
      gate.setMasterStop(false);
      gate.setOccupancy('H01', 120);
      renderHallCards();
      selectPackage('PKG-001');
      return runAdmit();
    }
    case 'neighbor-h02': {
      gate.setStopLock('H02', false);
      gate.setOccupancy('H02', 12);
      renderHallCards();
      selectPackage('PKG-010');
      return runAdmit();
    }
    case 'tamper':
      selectPackage('PKG-008', 'T-H01-008-001');
      return runAdmit();
    case 'revoked':
      selectPackage('PKG-006', 'T-H01-006-001');
      return runAdmit();
    case 'replay': {
      selectPackage('PKG-001', 'T-H01-001-001');
      await runAdmit();
      const d2 = await runAdmit({ packageId: 'PKG-001', ticketId: 'T-H01-001-001' });
      toast('同一张票第二次扫描 → 消费滞旧/重放拦截', d2?.allowed ? 'ok' : 'bad');
      return d2;
    }
    case 'stop': {
      gate.setStopLock('H01', true);
      renderHallCards();
      selectPackage('PKG-002');
      const d = await runAdmit();
      toast('H01 止闸锁已合上；可点“隔壁邻厅有效票”验证 H02 照常', 'bad');
      return d;
    }
    case 'full': {
      gate.setStopLock('H05', false);
      gate.setOccupancy('H05', HALL_BY_ID.H05.capacity);
      renderHallCards();
      selectPackage('PKG-034');
      return runAdmit();
    }
    case 'stale': {
      selectPackage('PKG-002', 'T-H01-002-001');
      return runAdmit();
    }
  }
}

async function doRollover() {
  if (!runtime.rollover) { toast('当前运行时未附带换版样例', 'bad'); return; }
  const v2 = runtime.rollover;
  const list = runtime.packages.map((p) => {
    if (p.id === 'PKG-001') return v2.packages.find((x) => x.id === 'PKG-001');
    if (p.id === 'PKG-009') return v2.packages.find((x) => x.id === 'PKG-009');
    return p;
  });
  try {
    store = await WhitelistStore.create({
      rootPublicKey,
      crlEnvelope: store.crlEnvelope,
      packages: list,
      activeVersion: WL_VERSION_V2,
      issuerNames: Object.fromEntries(runtime.issuers.map((i) => [i.issuerId, i.name])),
    });
    gate.bindStore(store);
    await ledger.append({
      type: 'WHITELIST_ROLLOVER',
      code: 'WL_ROLLOVER_V2',
      decision: 'INFO',
      fromVersion: WL_VERSION,
      toVersion: WL_VERSION_V2,
      packageIds: v2.packages.map((p) => p.id),
      rootSigDigest: String(v2.manifest.rootSig).slice(0, 16),
      ts: Date.now(),
    });
    persistLedger();
    renderBadges();
    renderPackageSelect('PKG-001');
    await refreshChainStatus();
    toast('白名单已换版 v2：PKG-001/009 重签；其余 v1 包将判消费滞旧', 'ok');
  } catch {
    toast('换版失败，已保持旧版本', 'bad');
  }
}

async function switchCrl(index) {
  try {
    const env = runtime.crlVersions[index];
    const res = await store.applyCrl(env);
    await ledger.append({
      type: 'CRL_ROTATION',
      code: res.version,
      decision: 'INFO',
      revokedCount: res.revoked,
      ts: Date.now(),
    });
    persistLedger();
    renderBadges();
    renderLedger();
    await refreshChainStatus();
    toast(`撤销表已切换到 ${res.version}（${res.revoked} 个撤销条目），实时生效`, 'ok');
  } catch {
    toast('撤销表签名校验失败，已拒绝载入', 'bad');
  }
}

function bindEvents() {
  els.masterBtn.addEventListener('click', () => {
    gate.setMasterStop(!gate.masterStop);
    renderHallCards();
    toast(gate.masterStop ? '应急止闸总锁已合上' : '总锁已断开', gate.masterStop ? 'bad' : 'ok');
  });

  els.hallCards.addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-hall-stop],button[data-hall-set],button[data-hall-plus],button[data-hall-minus]');
    if (!btn) return;
    const hallId = btn.dataset.hallStop ?? btn.dataset.hallSet ?? btn.dataset.hallPlus ?? btn.dataset.hallMinus;
    if (btn.dataset.hallStop) {
      const cur = gate.hallState(hallId).hallStopLocked;
      gate.setStopLock(hallId, !cur);
      renderHallCards();
      toast(`${hallId} 止闸锁${cur ? '已解除' : '已合上'}`, cur ? 'ok' : 'bad');
    } else if (btn.dataset.hallSet) {
      const input = els.hallCards.querySelector(`input[data-hall-occ-input="${hallId}"]`);
      gate.setOccupancy(hallId, Number(input.value));
      renderHallCards();
      toast(`${hallId} 实时人数设为 ${gate.hallState(hallId).occupancy}`);
    } else if (btn.dataset.hallPlus) {
      gate.adjustOccupancy(hallId, 1);
      renderHallCards();
    } else if (btn.dataset.hallMinus) {
      gate.adjustOccupancy(hallId, -1);
      renderHallCards();
    }
  });

  els.pkgSelect.addEventListener('change', () => renderTicketSelect());
  els.admitBtn.addEventListener('click', () => runAdmit());
  els.rolloverBtn.addEventListener('click', doRollover);
  els.crlV2Btn.addEventListener('click', () => switchCrl(1));
  els.crlV1Btn.addEventListener('click', () => switchCrl(0));
  els.verifyBtn.addEventListener('click', refreshChainStatus);
  els.refreshBtn.addEventListener('click', () => { renderLedger(); refreshChainStatus(); });
  els.sealBtn.addEventListener('click', async () => {
    const seal = await ledger.seal('gate-console-manual');
    persistLedger();
    renderLedger();
    await refreshChainStatus();
    toast(`历史流水已封存（截至 #${seal.headSeq}）`, 'ok');
  });

  for (const [id, kind] of [
    ['scn-valid-h01', 'valid-h01'], ['scn-neighbor-h02', 'neighbor-h02'],
    ['scn-tamper', 'tamper'], ['scn-revoked', 'revoked'], ['scn-replay', 'replay'],
    ['scn-stop', 'stop'], ['scn-full', 'full'], ['scn-stale', 'stale'],
  ]) {
    $(id).addEventListener('click', () => scenario(kind));
  }
}

async function bootstrap() {
  try {
    runtime = await deriveRuntime();
    rootPublicKey = await importPublicJwk(runtime.root.publicJwk);
    const issuerNames = Object.fromEntries(runtime.issuers.map((i) => [i.issuerId, i.name]));
    ledger = await loadLedger();
    store = await WhitelistStore.create({
      rootPublicKey,
      crlEnvelope: runtime.crl,
      packages: runtime.packages,
      activeVersion: WL_VERSION,
      issuerNames,
    });
    gate = new GateConsole({ store, ledger, gateId: 'GATE-CONSOLE-01' });
    gate.hydrateFromLedger();

    bindEvents();
    renderBadges();
    renderHallCards();
    renderPackageSelect('PKG-001');
    renderLedger();
    await refreshChainStatus();
    els.admitBtn.disabled = false;
    els.result.dataset.state = 'idle';
    els.decision.textContent = '待判定';
    els.code.textContent = '—';
    toast('闸机放行台就绪：40 份包已载入，流水已恢复', 'ok');
  } catch (err) {
    els.result.dataset.state = 'deny';
    els.decision.textContent = '终端启动失败';
    els.code.className = 'code-chip bad';
    els.code.textContent = CODE.INTERNAL;
    toast('启动失败，请联系运维（错误详情见运维日志）', 'bad');
  }
}

bootstrap();
