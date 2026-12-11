# 回响地下音乐厅 · 离线检票核验终端 + 场馆入场闸机放行台（fe-sec-072）

弱网地下音乐厅场景：检票依赖**提前同步进终端的离线白名单包**。旧实现只看清单文件名与外框，
改掉清单里一个字节、或塞入发行方早已吊销的旧签发凭证，检票机照样抬杆，还把内部路径与调试栈
直印在观众屏。本项目用**真实离线密码学验签 + 实时撤销比对 + 闸机物理红线 + 哈希链流水**
重建整条链路，并把公开观众屏与运维诊断面严格隔离。

## 三关验收（一条命令）

```bash
npm install        # 仅开发/测试需要 esbuild、playwright；核心运行时零依赖
npm run verify     # 构建体积关 + 泄密扫描 + 200ms/10MiB 性能内存关 + 全部 Node/浏览器用例
npm test           # 等价于 pretest 构建 + node:test（21 个 Node 断言 + 2 个 Playwright E2E）
```

单独入口：

| 命令 | 作用 |
| --- | --- |
| `npm run build` | esbuild 最小化构建到 `dist/`，输出 `dist/build-manifest.json` 体积清单；无 esbuild 时回退拷贝原生 ESM 源码 |
| `npm run serve` | 启动静态服务器 `http://127.0.0.1:4173/`（公开屏 `/`，闸机台 `/gate`）；优先服务 `dist/`，可用 `ECHO_SERVE_SRC=1` 强制源码模式 |
| `npm run provision` | 启动现场派生并把**公开**同步材料写入 gitignored 的 `.runtime/sync/`（40 包、凭证、两版 CRL、`report.json`），**不写任何私钥** |
| `npm run scan` | 全树泄密扫描：私钥块/私钥 JWK、绝对源目录、UI 堆栈渲染、浏览器包 Node 内置 |
| `npm run perf` | 40 份冷批量验签时延 + 批后内存增幅实测（`--expose-gc`） |
| `npm run e2e` | 仅跑 Playwright 浏览器三关用例（自动拉起服务器；Chromium 缺系统库时用例自动 skip） |

最近一次实测（本机 arm64 容器，Node 20.20）：

- 40 份冷批量验签 **≈ 3.7 ms**（预算 200 ms）；热缓存 ≈ 1 ms；冷批实跑 40 次 P-256 包签名验签。
- 批后堆增幅 **≤ 0.6 MiB**（预算 10 MiB）。
- 公开屏冷启动初始程序（`index.html + styles.css + app.js`）**≈ 36.6 KB**（预算 131 000 B）；
  运维诊断 chunk `ops/ops-panel.js` ≈ 18.5 KB，**点击“运维排障”才动态 import**，冷启动网络请求为 0。
- 40 包分类精确为 **28 完好在期 / 6 单字节篡改（`E_SIG_INVALID`）/ 6 已撤发行号（`E_ISSUER_REVOKED`，ISS-909）**。
- `npm test`：**23/23 通过**（含 2 个真实 Chromium E2E）。

## 页面

- **公开检票屏** `http://127.0.0.1:4173/`（`src/public/`）：观众选包/选票 → 当下按需验签 →
  只显示观众安全文案与场次/厅/票号/座位。右下角“运维排障”点击后才载入懒加载诊断模块。
- **运维诊断面板**（公开屏内懒加载）：现场派生信息、根信任锚、四个发行号状态、撤销表条目
  （明列 `ISS-909` 等失效发行号）、40 包逐行结构化拒码与签名/撤销检查、批量耗时、
  一键推送 CRL v2（追加吊销 ISS-101）并实时看到 ISS-101 包即刻拒验而邻厅 ISS-202 仍过。
- **闸机放行台** `http://127.0.0.1:4173/gate`（`src/gate/`）：读取已验场次与发行号，
  叠加应急止闸总锁/分厅锁、厅内实时容量红线、票号归属与一次性消费；八种剧本一键演练；
  历史流水哈希链表 + 验链/封存 + localStorage 重启验链恢复。

## 40 份包的剧本分布（规格即代码 `src/core/plan.js`）

| 厅 | 区间 | 有效发行 | 异常包 |
| --- | --- | --- | --- |
| H01 星海主厅（容量 600） | PKG-001–008 | ISS-101 | 006 撤销(ISS-909)、008 单字节篡改 |
| H02 萤火邻厅（容量 80，隔壁小厅） | PKG-009–016 | ISS-202 | 013 撤销、014 篡改 |
| H03 回声中厅（240） | PKG-017–024 | ISS-101 | 021/024 篡改、022 撤销 |
| H04 穹顶小厅（120） | PKG-025–032 | ISS-303 | 029 篡改、030 撤销 |
| H05 B1 地下剧场（60） | PKG-033–040 | ISS-202 | 033/039 撤销、038 篡改 |

篡改包由派生器对“正确签名后的规范包文件字节”翻转**恰好 1 个 ASCII 字节**（首张票号末位数字，
证据 `diffBytes === 1`），签名保持原样——与彩排攻击完全同形；测试另对任意完好包做随机字节/签名段/
JSON 结构破坏，全部必拒。

## 信任链与核验顺序（`src/core/`，浏览器与 Node 同一份 ESM）

```
根密钥对(ECDSA P-256，启动现场生成，私钥不出闭包/不落盘)
  ├─ 签发行凭证 credential{issuerId, serial, publicJwk, 有效期}（每发行号一份）
  └─ 签撤销表 CRL{version, revoked[{issuerId,serial,reason,revokedAt}]}（v1 撤 ISS-909；v2 追加 ISS-101）
发行号私钥（启动现场生成，仅签名期持有）
  └─ 对 canonicalJSON(票包载荷) 签名 → 40 份 PackageEnvelope{payload, credential, sig}
```

`WhitelistStore.verifyArtifact()` 判定顺序，任一不过即返回稳定结构化拒码：

1. 包 JSON/结构合法（`E_PKG_MALFORMED`）；
2. 发行凭证根签名 + 凭证窗口（`E_CRED_SIGNATURE` / `E_CRED_WINDOW`），按凭证摘要缓存；
3. 票包载荷签名（**单字节改动在此被拦**，`E_SIG_INVALID`），按包字节 SHA-256 缓存；
4. **当前**撤销表实时比对发行号/凭证序号（`E_ISSUER_REVOKED`，带 `revokedIssuerId`）；
5. 场次在期窗口（`E_SESSION_PERIOD`）；
6. 当前同步白名单版本一致（`E_WL_VERSION_STALE`，消费滞旧）。

### 时延 vs 鲜度的取舍（题目核心张力）

- **同步全量预验路径**：`verifyAll()` 有界并发（默认 8）+ 进度回调 + 可选分片 yield，
  同步后一次预验并缓存**密码学完整性**结论（按包摘要），进场最快；
- **检票当下按需路径**：闸机/公开屏每次只验被扫包，签名走原生 WebCrypto（亚毫秒级），
  高频入场也不阻塞主线程（密码运算在浏览器原生线程池）；
- **鲜度关键**：缓存的只是“字节→签名/凭证是否真实”，撤销表、在期、版本**每次判定实时读取当前快照**。
  撤销表更新只需 `applyCrl(新表)`（新表本身必须过根签名），立即对全部包生效，
  **不需要整批失效重验签名**（测试断言换表后重验 PKG-001 `cached=true` 且验签计数不增）。

## 闸机放行台（`src/core/gate.js` + `ledger.js`）

`GateConsole.admit({packageId, ticketId})` 在验签结论之上依次过：

1. 包在当前快照（`E_PKG_NOT_SYNCED`）；2. 离线验签/撤销/在期/版本；
3. 厅配置（`E_HALL_UNKNOWN`）；4. 应急止闸总锁或本厅锁（`E_GATE_STOP_LOCK`，记 `lockScope`）；
5. 厅内实时人数 ≥ 容量（`E_HALL_CAPACITY`，记 occupancy/capacity）；
6. 票号归属包内名单（`E_TICKET_UNKNOWN`）与一次性消费（`E_TICKET_CONSUMED`，重放拦截）。

每次判定（ALLOW/DENY/换版/换表）都写入 **append-only 哈希链流水**：
`hash = SHA256(canonical(seq, ts, type, 业务字段, prevHash))`，记录落账即 `Object.freeze`，
类不提供 update/delete；`seal()` 对封存点前缀加盖检查点，之后仍可追加；
`Ledger.load()` 反序列化强制验链，任何旧字段/哈希篡改抛 `E_LEDGER_TAMPERED`。
闸机页把流水存 localStorage，重启 `Ledger.load` 验链并 `hydrateFromLedger()` 重建消费集合与人数。

**换版落账**：测试与界面演练中，v1 账本先落 PKG-001/009 的 `WL-20261210-v1` 放行；
执行 `WL-20261210-v2` 换版（PKG-001/009 同发行号重签升版、根签名版本公告）后，
新放行随 v2 落同一账本；仍持 v1 的 PKG-002 判 `E_WL_VERSION_STALE`。
合 H01 止闸或 H05 满员只拦本厅，H02 萤火邻厅（余位充足）照常放行。

## 公开/运维信息隔离

- 私钥：密钥对只在 `deriveRuntime()` 调用内存中生成，根/发行私钥仅存在于签名闭包，
  返回的公开运行时只有 JWK 公钥与签名数据；仓库源码、`dist/` 编译件、`.runtime/sync/`
  均无私钥材料（`npm run scan` 与 `test/security.test.mjs` 自动断言；`provision` 显式 `privateKeysWritten:false`）。
- 观众屏渲染层只取 `ok/title/publicMessage` 与场次公开字段；结构化拒码、发行号、检查细节只进
  懒加载的 ops 面板与闸机台。E2E 断言观众屏 DOM 不含 `E_*` 拒码、`ISS-909`、绝对路径、栈帧。
- 所有 UI 异常收敛为 `E_INTERNAL` + 中文安全文案；UI 源码不读取 `.stack`；扫描器禁止
  `/workspace`、`/home/...`、`file:///` 等源目录进入 `src/public|src/gate|dist`。
- 运维诊断模块是独立 chunk，`index.html` 无其 `<script>`/`modulepreload`，app 以变量说明符
  动态 `import('./ops/ops-panel.js')`，E2E 监听网络确认冷启动零请求、点击后才请求。

## 目录结构

```
src/core/            同构核心（Node 测试与浏览器共用，零运行时依赖，仅用原生 WebCrypto）
  encoding.js        canonical JSON / base64url / hex / 定长比较
  crypto.js          ECDSA P-256 SHA-256 签名验签、JWK、摘要
  codes.js           结构化拒码 + 观众安全文案 + 运维说明 + 错误收敛
  plan.js            场馆/厅/发行号/撤销号/40 包剧本与载荷构造
  derive.js          启动现场派生：根与发行密钥对、凭证、两版 CRL、40 包、1 字节篡改证据、v2 换版
  verifier.js        WhitelistStore：链验证、实时 CRL/窗口/版本、摘要缓存、有界并发批量
  ledger.js          哈希链 append-only 流水、seal 检查点、验链、防篡改 load
  gate.js            GateConsole：止闸锁/容量/消费/版本落账
src/public/          公开检票屏（index.html + styles.css + app.js + ops/ops-panel.js 懒加载）
src/gate/            闸机放行台（gate.html + gate.css + gate.js）
scripts/             build / serve / provision / leak-scan / perf-check / verify-all
test/                core / gate / security / perf / e2e（node:test + Playwright）
dist/                构建产物（gitignore；npm run build 生成）
.runtime/sync/       provision 公开同步材料（gitignore；不写私钥）
```

## 浏览器 E2E 的环境说明

本仓库的 E2E 使用 Playwright 自带 Chromium；若运行环境缺少 `libnspr4` 等系统库，
`test/e2e.test.mjs` 会尝试 `LD_LIBRARY_PATH=/tmp/chromelibs/...`（本机已用 `apt-get download`
解包的依赖），仍无法启动时两个浏览器用例标记 **skip** 而非失败；密码学与闸机三关的硬指标
全部由不依赖浏览器的 Node 套件强制断言。
