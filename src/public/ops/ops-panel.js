// 运维诊断面板（懒加载 chunk）：仅在公开屏点击“运维排障”后由 app.js 动态 import。
// 这里是唯一允许明列结构化拒码、失效发行号、逐包密码学检查细节的界面。
// 仍坚持：不渲染 Error.stack、不出现源目录/绝对路径、不接触私钥序列化。

import { summarize } from '../../core/verifier.js';
import { CODE, opsLabel } from '../../core/codes.js';

const OPS_CSS = `
.ops-overlay{position:fixed;inset:0;z-index:50;background:rgba(4,7,16,.78);backdrop-filter:blur(6px);
  display:flex;justify-content:center;align-items:flex-start;overflow-y:auto;padding:28px 18px;
  font-family:"PingFang SC","Microsoft YaHei","Noto Sans CJK SC",system-ui,sans-serif;color:#eef2ff;}
.ops-panel{width:min(1180px,100%);background:#121729;border:1px solid #2a3457;border-radius:18px;
  box-shadow:0 30px 80px rgba(0,0,0,.55);overflow:hidden;}
.ops-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:18px 22px;
  background:linear-gradient(135deg,#1b2342,#141a30);border-bottom:1px solid #2a3457;position:sticky;top:0;z-index:2;}
.ops-head h2{margin:0;font-size:1.18rem;letter-spacing:.06em;}
.ops-head .sub{color:#9aa6cf;font-size:.82rem;margin-top:3px;}
.ops-close{background:#232c4e;color:#eef2ff;border:1px solid #3a4675;border-radius:10px;padding:9px 16px;
  cursor:pointer;font-size:.9rem;font-family:inherit;}
.ops-close:hover{border-color:#7c9cff;}
.ops-body{padding:20px 22px 26px;display:flex;flex-direction:column;gap:18px;}
.ops-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px;}
.ops-card{background:#171d33;border:1px solid #2a3457;border-radius:14px;padding:16px 18px;}
.ops-card h3{margin:0 0 12px;font-size:.95rem;color:#5eead4;letter-spacing:.05em;}
.ops-kv{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:.85rem;}
.ops-kv dt{color:#9aa6cf;} .ops-kv dd{margin:0;word-break:break-all;}
.ops-table-wrap{overflow-x:auto;border:1px solid #2a3457;border-radius:14px;}
table.ops-table{width:100%;border-collapse:collapse;font-size:.82rem;min-width:920px;}
.ops-table th,.ops-table td{padding:9px 11px;border-bottom:1px solid #232c4e;text-align:left;white-space:nowrap;}
.ops-table th{position:sticky;top:0;background:#1b2342;color:#9aa6cf;font-weight:600;z-index:1;}
.ops-table tr:last-child td{border-bottom:0;}
.ops-table tr.row-ok td:first-child{box-shadow:inset 3px 0 0 #34d399;}
.ops-table tr.row-deny-sig td:first-child{box-shadow:inset 3px 0 0 #fb7185;}
.ops-table tr.row-deny-revoked td:first-child{box-shadow:inset 3px 0 0 #fbbf24;}
.code-chip{display:inline-block;padding:2px 8px;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.76rem;
  background:#232c4e;color:#c7d2fe;border:1px solid #3a4675;}
.code-chip.bad{background:rgba(251,113,133,.14);color:#fda4af;border-color:rgba(251,113,133,.4);}
.code-chip.rev{background:rgba(251,191,36,.14);color:#fcd34d;border-color:rgba(251,191,36,.4);}
.code-chip.ok{background:rgba(52,211,153,.14);color:#6ee7b7;border-color:rgba(52,211,153,.4);}
.ops-btn{background:linear-gradient(135deg,#6d8bff,#8b5cf6);color:#fff;border:0;border-radius:10px;
  padding:10px 16px;font-size:.88rem;font-weight:700;cursor:pointer;font-family:inherit;margin:0 8px 10px 0;}
.ops-btn.secondary{background:#232c4e;border:1px solid #3a4675;font-weight:600;}
.ops-btn:disabled{opacity:.55;cursor:wait;}
.ops-chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px;}
.ops-chip{font-size:.8rem;padding:5px 11px;border-radius:999px;border:1px solid #3a4675;background:#1d2542;color:#c7d2fe;}
.ops-chip.good{color:#6ee7b7;border-color:rgba(52,211,153,.4);background:rgba(52,211,153,.1);}
.ops-chip.bad{color:#fda4af;border-color:rgba(251,113,133,.4);background:rgba(251,113,133,.1);}
.ops-chip.rev{color:#fcd34d;border-color:rgba(251,191,36,.4);background:rgba(251,191,36,.1);}
.ops-banner{border-radius:10px;padding:10px 14px;font-size:.85rem;margin-bottom:12px;border:1px solid;}
.ops-banner.err{color:#fda4af;border-color:rgba(251,113,133,.45);background:rgba(251,113,133,.1);}
.ops-banner.info{color:#a5f3fc;border-color:rgba(94,234,212,.4);background:rgba(94,234,212,.08);}
.ops-muted{color:#9aa6cf;font-size:.8rem;line-height:1.7;}
.ops-revoked-list{display:flex;flex-direction:column;gap:8px;margin-top:6px;}
.ops-rev-item{border:1px solid rgba(251,191,36,.35);background:rgba(251,191,36,.08);border-radius:10px;padding:9px 12px;font-size:.83rem;}
.ops-rev-item b{color:#fcd34d;font-family:ui-monospace,monospace;}
.ops-progress{height:6px;border-radius:99px;background:#232c4e;overflow:hidden;margin-top:10px;}
.ops-progress > i{display:block;height:100%;width:0;background:linear-gradient(90deg,#7c9cff,#5eead4);transition:width .15s;}
`;

function h(tag, attrs = {}, children = []) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else el.setAttribute(k, v);
  }
  for (const c of [].concat(children)) {
    if (c == null) continue;
    el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
  }
  return el;
}

function fmtTime(ms) {
  const d = new Date(ms);
  return d.toLocaleString('zh-CN', { hour12: false });
}

export async function mountOpsPanel({ root, runtime, store, onClose }) {
  if (!document.getElementById('ops-style')) {
    const style = h('style', { id: 'ops-style', text: OPS_CSS });
    document.head.appendChild(style);
  }
  root.innerHTML = '';

  const overlay = h('div', { class: 'ops-overlay', role: 'dialog', 'aria-modal': 'true', 'aria-label': '运维诊断面板' });
  const panel = h('div', { class: 'ops-panel' });
  const head = h('div', { class: 'ops-head' }, [
    h('div', {}, [
      h('h2', { text: '运维诊断面板 · 离线验签与撤销状态' }),
      h('div', { class: 'sub', text: '仅运维设备可见：明列失效发行号与结构化拒码；公开屏不加载本模块。' }),
    ]),
    h('button', { class: 'ops-close', type: 'button', text: '关闭面板', onclick: () => { root.innerHTML = ''; onClose?.(); } }),
  ]);
  const body = h('div', { class: 'ops-body' });
  panel.appendChild(head);
  panel.appendChild(body);
  overlay.appendChild(panel);
  root.appendChild(overlay);

  const bannerSlot = h('div');
  body.appendChild(bannerSlot);

  function banner(kind, text) {
    bannerSlot.innerHTML = '';
    bannerSlot.appendChild(h('div', { class: `ops-banner ${kind}`, text }));
  }

  // ---- 派生与信任材料 ----
  const issuerRows = runtime.issuers.map((i) => {
    const revoked = runtime.crl.crl.revoked.some((r) => r.issuerId === i.issuerId);
    return h('div', { class: 'ops-kv' }, [
      h('dt', { text: '发行号' }),
      h('dd', {}, [
        h('span', { class: `code-chip ${revoked ? 'rev' : 'ok'}`, text: i.issuerId }),
        ` ${i.name}`,
        revoked ? '（当前撤销表已吊销）' : '（有效）',
      ]),
    ]);
  });
  const deriveCard = h('section', { class: 'ops-card' }, [
    h('h3', { text: '启动现场派生（密钥不落代码树）' }),
    h('div', { class: 'ops-kv' }, [
      h('dt', { text: '派生时刻' }), h('dd', { text: fmtTime(runtime.derivedAt) }),
      h('dt', { text: '根信任锚' }), h('dd', { text: runtime.root.trustAnchor }),
      h('dt', { text: '算法' }), h('dd', { text: 'ECDSA P-256 + SHA-256（WebCrypto 原生）' }),
      h('dt', { text: '票包数量' }), h('dd', { text: String(runtime.packages.length) }),
    ]),
    h('div', { style: 'height:10px' }),
    ...issuerRows,
  ]);

  // ---- 撤销表 ----
  const crlCard = h('section', { class: 'ops-card' }, [
    h('h3', { text: '撤销表（实时比对）' }),
    h('div', { class: 'ops-kv', id: 'ops-crl-kv' }, [
      h('dt', { text: '当前版本' }), h('dd', { id: 'ops-crl-version', text: store.crlVersion ?? '—' }),
      h('dt', { text: '撤销条目' }), h('dd', { id: 'ops-crl-count', text: '—' }),
    ]),
    h('div', { class: 'ops-revoked-list', id: 'ops-revoked-list' }),
    h('div', { style: 'height:12px' }),
    h('button', {
      class: 'ops-btn', type: 'button', id: 'ops-push-crl2',
      text: '推送 CRL v2（追加吊销 ISS-101）',
      onclick: () => switchCrl(1),
    }),
    h('button', {
      class: 'ops-btn secondary', type: 'button', id: 'ops-reset-crl1',
      text: '回退 CRL v1',
      onclick: () => switchCrl(0),
    }),
    h('p', { class: 'ops-muted', text: '换表只替换已签名撤销快照，完整性签名缓存继续命中；撤销即刻生效，无需 40 包整批重验。' }),
  ]);

  // ---- 批量预验 ----
  const batchCard = h('section', { class: 'ops-card' }, [
    h('h3', { text: '同步后全量预验 / 批量验签' }),
    h('button', { class: 'ops-btn', type: 'button', id: 'ops-run-batch', text: '对 40 份包执行批量预验' }),
    h('div', { class: 'ops-kv' }, [
      h('dt', { text: '批量耗时' }), h('dd', { id: 'ops-batch-ms', text: '未执行' }),
      h('dt', { text: '预算' }), h('dd', { text: '冷批量 ≤ 200 ms（实测见 perf 关卡）' }),
      h('dt', { text: 'JS 堆' }), h('dd', { id: 'ops-heap', text: performance.memory ? `${(performance.memory.usedJSHeapSize / 1048576).toFixed(1)} MiB` : '当前浏览器不暴露' }),
    ]),
    h('div', { class: 'ops-progress' }, [h('i', { id: 'ops-progress-bar' })]),
    h('div', { class: 'ops-chips', id: 'ops-summary-chips' }),
  ]);

  const grid = h('div', { class: 'ops-grid' }, [deriveCard, crlCard, batchCard]);

  // ---- 明细表 ----
  const tableWrap = h('div', { class: 'ops-table-wrap' }, [
    h('table', { class: 'ops-table', id: 'ops-package-table' }, [
      h('thead', {}, [h('tr', {}, [
        h('th', { text: '票包' }), h('th', { text: '厅' }), h('th', { text: '声称发行号' }),
        h('th', { text: '包签名' }), h('th', { text: '撤销' }), h('th', { text: '结构化拒码' }),
        h('th', { text: '运维说明' }), h('th', { text: '耗时 ms' }),
      ])]),
      h('tbody', { id: 'ops-table-body' }, [h('tr', {}, [h('td', { colspan: '8', class: 'ops-muted', text: '点击“执行批量预验”生成逐包结果。' })])]),
    ]),
  ]);

  const arch = h('section', { class: 'ops-card' }, [
    h('h3', { text: '时延 / 鲜度取舍的落地方式' }),
    h('p', { class: 'ops-muted', text: '同步阶段可一次性批量预验并缓存“密码学完整性”结论（按包字节摘要），进场核验最快；但撤销表/在期/版本是每次判定实时读取的策略快照——撤销更新只需 applyCrl，立即对全部包生效，避免整批失效重验。高频入场时按需单包验签走原生 WebCrypto（P-256 验签亚毫秒级），批量并发上限 8 并可分片让出主线程。' }),
  ]);

  body.appendChild(grid);
  body.appendChild(tableWrap);
  body.appendChild(arch);

  function renderCrl() {
    const crl = store.crl;
    document.getElementById('ops-crl-version').textContent = crl.version;
    document.getElementById('ops-crl-count').textContent = String(crl.revoked.length);
    const list = document.getElementById('ops-revoked-list');
    list.innerHTML = '';
    for (const r of crl.revoked) {
      list.appendChild(h('div', { class: 'ops-rev-item' }, [
        h('b', { text: r.issuerId }),
        `　凭证序号 ${r.serial ?? '—'}　·　${r.reason ?? '撤销'}　·　${fmtTime(r.revokedAt)}`,
      ]));
    }
  }

  function codeChip(code) {
    const cls = code === CODE.OK ? 'ok' : code === CODE.ISSUER_REVOKED ? 'rev' : 'bad';
    return h('span', { class: `code-chip ${cls}`, dataset: { code }, text: code });
  }

  let lastResults = null;
  function renderTable(results) {
    lastResults = results;
    const tbody = document.getElementById('ops-table-body');
    tbody.innerHTML = '';
    for (const r of results) {
      const rowClass = r.ok ? 'row-ok' : r.code === CODE.ISSUER_REVOKED ? 'row-deny-revoked' : 'row-deny-sig';
      const sigCell = r.checks.packageSignature === false
        ? h('span', { class: 'code-chip bad', text: 'FAIL' })
        : h('span', { class: 'code-chip ok', text: 'OK' });
      let revCell;
      if (r.code === CODE.ISSUER_REVOKED) {
        revCell = h('span', { class: 'code-chip rev', text: r.details?.revokedIssuerId ?? 'REVOKED' });
      } else if (r.checks.packageSignature === false || r.checks.credentialSignature === false) {
        // 密码学链已断，不会再走到撤销比对。
        revCell = h('span', { class: 'code-chip', text: '未到达' });
      } else if (r.checks.crl) {
        revCell = h('span', { class: 'code-chip ok', text: '未撤销' });
      } else {
        revCell = h('span', { class: 'code-chip', text: '—' });
      }
      const label = r.ok ? opsLabel(CODE.OK) : opsLabel(r.code);
      const tr = h('tr', { class: rowClass, dataset: { pkg: r.packageId, code: r.code, ok: String(r.ok) } }, [
        h('td', { text: r.packageId }),
        h('td', { text: `${r.hallId ?? ''} ${r.hallName ?? ''}` }),
        h('td', { text: r.issuerId ?? '—' }),
        h('td', {}),
        h('td', {}),
        h('td', {}),
        h('td', { class: 'ops-muted', text: label }),
        h('td', { text: String(r.totalMs) }),
      ]);
      tr.children[3].appendChild(sigCell);
      tr.children[4].appendChild(revCell);
      tr.children[5].appendChild(codeChip(r.code));
      tbody.appendChild(tr);
    }
    const sum = summarize(results);
    const chips = document.getElementById('ops-summary-chips');
    chips.innerHTML = '';
    chips.appendChild(h('span', { class: 'ops-chip good', text: `通过 ${sum.ok}/40` }));
    for (const [code, n] of Object.entries(sum.byCode).sort()) {
      if (code === CODE.OK) continue; // 绿色“通过” chip 已汇总 OK 数量
      const cls = code === CODE.ISSUER_REVOKED ? 'rev' : 'bad';
      chips.appendChild(h('span', { class: `ops-chip ${cls}`, text: `${code} × ${n}` }));
    }
  }

  async function runBatch() {
    const btn = document.getElementById('ops-run-batch');
    const bar = document.getElementById('ops-progress-bar');
    btn.disabled = true;
    btn.textContent = '批量验签中…';
    bar.style.width = '0%';
    try {
      const t0 = performance.now();
      const results = await store.verifyAll(runtime.packages, {
        concurrency: 8,
        yieldEvery: 10,
        onEach: (_r, _i, done, total) => { bar.style.width = `${Math.round((done / total) * 100)}%`; },
      });
      const ms = Number((performance.now() - t0).toFixed(2));
      document.getElementById('ops-batch-ms').textContent = `${ms} ms（${ms <= 200 ? '达标 ≤200ms' : '超预算！'}）`;
      if (performance.memory) {
        document.getElementById('ops-heap').textContent = `${(performance.memory.usedJSHeapSize / 1048576).toFixed(1)} MiB`;
      }
      renderTable(results);
      banner('info', `批量预验完成：${results.filter((r) => r.ok).length} 份可信放行，${results.filter((r) => !r.ok).length} 份当场拒验（明细见下表）。`);
    } catch {
      banner('err', `批量预验异常：${CODE.INTERNAL}（详情见运维日志，不向公开屏输出堆栈）`);
    } finally {
      btn.disabled = false;
      btn.textContent = '对 40 份包执行批量预验';
    }
  }

  async function switchCrl(index) {
    try {
      const env = runtime.crlVersions[index];
      const res = await store.applyCrl(env);
      renderCrl();
      banner('info', `已载入签名撤销表 ${res.version}，撤销条目 ${res.revoked}；正在用实时撤销状态重新判定…`);
      await runBatch();
    } catch {
      banner('err', `撤销表载入失败：${CODE.CRL_BAD_SIGNATURE}`);
    }
  }

  renderCrl();
  // 打开面板即自动跑一次全量预验，让诊断表即时可见（懒加载本身已满足冷启动隔离）。
  await runBatch();

  // 暴露给同页自动化与运维控制台的只读句柄（不含私钥）。
  root.__opsApi = { runBatch, switchCrl, getResults: () => lastResults };
}
