// 公开检票屏入口（冷启动模块图只含核验核心与公开 UI）。
// 职责：现场派生离线信任材料 -> 载入 40 份白名单包 -> 观众扫码当下按需核验。
// 信息隔离：本文件渲染到观众屏的只有安全文案与场次/厅/票号；
// 结构化拒码、发行号、批量诊断全部在点击“运维排障”后动态载入的 ops 模块。

import { deriveRuntime } from '../core/derive.js';
import { WhitelistStore } from '../core/verifier.js';
import { importPublicJwk } from '../core/crypto.js';
import { CODE, publicMessage } from '../core/codes.js';
import { WL_VERSION, HALLS } from '../core/plan.js';

// 变量说明符：保证构建期不会把运维诊断模块打进冷启动包；
// 运行时解析到 ./ops/ops-panel.js（构建产物为独立 chunk，源码模式为同目录模块）。
const OPS_SPECIFIER = './ops/ops-panel.js';

const els = {
  bootStatus: document.getElementById('boot-status'),
  bootDot: document.getElementById('boot-dot'),
  bootText: document.getElementById('boot-text'),
  packageSelect: document.getElementById('package-select'),
  ticketSelect: document.getElementById('ticket-select'),
  verifyBtn: document.getElementById('verify-btn'),
  result: document.getElementById('result'),
  resultIcon: document.getElementById('result-icon'),
  resultTitle: document.getElementById('result-title'),
  resultMessage: document.getElementById('result-message'),
  resultMeta: document.getElementById('result-meta'),
  opsEntry: document.getElementById('ops-entry'),
  opsRoot: document.getElementById('ops-root'),
};

let runtime = null;
let store = null;
let currentTickets = [];
let opsLoading = false;
let opsMounted = false;

function setBoot(kind, text) {
  els.bootDot.className = `dot dot-${kind}`;
  els.bootText.textContent = text;
}

function decodePayload(artifact) {
  try {
    const env = JSON.parse(new TextDecoder().decode(artifact.bytes));
    return env.payload ?? null;
  } catch {
    return null;
  }
}

function fillPackageSelect() {
  const groups = new Map(HALLS.map((h) => [h.hallId, { hall: h, items: [] }]));
  for (const p of runtime.packages) {
    const g = groups.get(p.hallId);
    if (g) g.items.push(p);
  }
  els.packageSelect.innerHTML = '';
  for (const { hall, items } of groups.values()) {
    const og = document.createElement('optgroup');
    og.label = `${hall.hallId} · ${hall.name}`;
    for (const p of items) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `${p.id}　${hall.name}　${p.fileName}`;
      og.appendChild(opt);
    }
    els.packageSelect.appendChild(og);
  }
  els.packageSelect.disabled = false;
}

function fillTicketSelect() {
  const pkgId = els.packageSelect.value;
  const artifact = store.getPackage(pkgId);
  const payload = artifact ? decodePayload(artifact) : null;
  currentTickets = payload?.tickets ?? [];
  els.ticketSelect.innerHTML = '';
  if (currentTickets.length === 0) {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = '（该包无可用票号）';
    els.ticketSelect.appendChild(opt);
    els.ticketSelect.disabled = true;
    return;
  }
  for (const t of currentTickets) {
    const opt = document.createElement('option');
    opt.value = t.ticketId;
    opt.textContent = `${t.ticketId}　${t.zone}　座位 ${t.seat}`;
    els.ticketSelect.appendChild(opt);
  }
  els.ticketSelect.disabled = false;
}

function setResult(state, title, message, meta = null) {
  els.result.dataset.state = state;
  els.resultTitle.textContent = title;
  els.resultMessage.textContent = message;
  if (meta && meta.length) {
    els.resultMeta.hidden = false;
    els.resultMeta.innerHTML = '';
    for (const [k, v] of meta) {
      const div = document.createElement('div');
      const dt = document.createElement('dt');
      dt.textContent = k;
      const dd = document.createElement('dd');
      dd.textContent = String(v);
      div.appendChild(dt);
      div.appendChild(dd);
      els.resultMeta.appendChild(div);
    }
  } else {
    els.resultMeta.hidden = true;
    els.resultMeta.innerHTML = '';
  }
}

const ICONS = {
  ok: '<svg viewBox="0 0 64 64" width="72" height="72"><circle cx="32" cy="32" r="28" fill="none" stroke="currentColor" stroke-width="3"/><path d="M20 33l8 8 17-18" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  bad: '<svg viewBox="0 0 64 64" width="72" height="72"><circle cx="32" cy="32" r="28" fill="none" stroke="currentColor" stroke-width="3"/><path d="M24 24l16 16M40 24L24 40" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round"/></svg>',
  idle: '<svg viewBox="0 0 64 64" width="72" height="72"><circle cx="32" cy="32" r="28" fill="none" stroke="currentColor" stroke-width="3"/><path d="M32 20v14l9 5" fill="none" stroke="currentColor" stroke-width="3.4" stroke-linecap="round"/></svg>',
  busy: '<svg viewBox="0 0 64 64" width="72" height="72"><circle cx="32" cy="32" r="28" fill="none" stroke="currentColor" stroke-width="3" stroke-dasharray="120 60"/></svg>',
};

async function onVerify() {
  if (!store) return;
  const pkgId = els.packageSelect.value;
  const ticketId = els.ticketSelect.value || null;
  const artifact = store.getPackage(pkgId);
  if (!artifact) {
    setResult('bad', '票券核验未通过', publicMessage(CODE.PKG_NOT_SYNCED));
    els.resultIcon.innerHTML = ICONS.bad;
    return;
  }

  els.verifyBtn.classList.add('is-loading');
  els.verifyBtn.disabled = true;
  els.resultIcon.innerHTML = ICONS.busy;
  setResult('busy', '正在离线验签…', '正在本机完成数字签名与撤销状态比对，无需网络。');

  try {
    // 检票当下按需逐包核验（密码学完整性结果在 store 内按摘要缓存）。
    const verdict = await store.verifyArtifact(artifact);

    if (!verdict.ok) {
      els.resultIcon.innerHTML = ICONS.bad;
      // 公开屏只呈现观众安全文案，绝不渲染 code / issuerId / stack / 路径。
      setResult('bad', '票券核验未通过', verdict.publicMessage);
      return;
    }

    // 票号归属校验（扫码票必须在该白名单包内）。
    if (ticketId) {
      const ticket = (verdict.tickets ?? []).find((t) => t.ticketId === ticketId);
      if (!ticket) {
        els.resultIcon.innerHTML = ICONS.bad;
        setResult('bad', '票券核验未通过', publicMessage(CODE.TICKET_UNKNOWN));
        return;
      }
      const hall = HALLS.find((h) => h.hallId === verdict.hallId);
      els.resultIcon.innerHTML = ICONS.ok;
      setResult(
        'ok',
        '核验通过 · 允许入场',
        `请前往 ${verdict.hallName ?? verdict.hallId} 对应通道，由闸机台完成止闸锁与容量复核。`,
        [
          ['音乐厅厅房', verdict.hallName ?? verdict.hallId],
          ['场次编号', verdict.sessionId ?? '—'],
          ['票号', ticket.ticketId],
          ['座位', `${ticket.zone} · ${ticket.seat}`],
        ],
      );
      void hall;
      return;
    }

    els.resultIcon.innerHTML = ICONS.ok;
    setResult('ok', '白名单包核验通过', `${verdict.hallName ?? ''} 场次名单真实有效，可扫码入场。`, [
      ['厅房', verdict.hallName ?? verdict.hallId],
      ['场次', verdict.sessionId ?? '—'],
      ['清单版本', '已同步'],
    ]);
  } catch {
    // 任何意外都收敛为观众友好文案；不向公开屏输出错误对象。
    els.resultIcon.innerHTML = ICONS.bad;
    setResult('bad', '检票系统繁忙', publicMessage(CODE.INTERNAL));
  } finally {
    els.verifyBtn.classList.remove('is-loading');
    els.verifyBtn.disabled = false;
  }
}

async function openOpsPanel() {
  if (opsLoading) return;
  opsLoading = true;
  els.opsEntry.setAttribute('aria-busy', 'true');
  els.opsEntry.textContent = '正在载入诊断模块…';
  try {
    const mod = await import(OPS_SPECIFIER);
    await mod.mountOpsPanel({
      root: els.opsRoot,
      runtime,
      store,
      onClose: () => {
        opsMounted = false;
        els.opsEntry.removeAttribute('aria-busy');
        els.opsEntry.innerHTML = '⚙ 运维排障';
      },
    });
    opsMounted = true;
    els.opsEntry.removeAttribute('aria-busy');
    els.opsEntry.innerHTML = '运维诊断已打开';
  } catch {
    els.opsEntry.removeAttribute('aria-busy');
    els.opsEntry.innerHTML = '⚙ 运维排障';
    setBoot('bad', '运维模块载入失败，请刷新终端');
  } finally {
    opsLoading = false;
  }
}

async function bootstrap() {
  els.packageSelect.addEventListener('change', fillTicketSelect);
  els.verifyBtn.addEventListener('click', onVerify);
  els.opsEntry.addEventListener('click', openOpsPanel);

  try {
    setBoot('warn', '正在现场派生密钥对、撤销表与 40 份票包…');
    // 启动现场派生：私钥仅存在于派生闭包/内存，不进入任何代码或缓存文件。
    runtime = await deriveRuntime();
    const rootPublicKey = await importPublicJwk(runtime.root.publicJwk);
    const issuerNames = Object.fromEntries(runtime.issuers.map((i) => [i.issuerId, i.name]));
    store = await WhitelistStore.create({
      rootPublicKey,
      crlEnvelope: runtime.crl,
      packages: runtime.packages,
      activeVersion: WL_VERSION,
      issuerNames,
    });

    fillPackageSelect();
    fillTicketSelect();
    els.verifyBtn.disabled = false;
    setBoot('ok', `离线就绪 · ${runtime.packages.length} 份白名单包 · 撤销表 ${store.crlVersion}`);
    els.resultIcon.innerHTML = ICONS.idle;
  } catch {
    setBoot('bad', '离线材料派生失败，请联系运维');
    setResult('bad', '检票终端未就绪', publicMessage(CODE.INTERNAL));
  }
}

bootstrap();
