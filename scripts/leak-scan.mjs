// 公开信息隔离扫描（三关之第二关的自动化部分）：
//  1) 源码树/公开编译件中不得出现私钥材料（PEM 私钥块、私钥 JWK 字段实值）；
//  2) 公开产物中不得出现源目录绝对路径（/workspace、/home/...、file:///、Windows 路径）；
//  3) 公开 UI 代码不得把 error.stack / 堆栈渲染到界面；
//  4) 公开浏览器包不得引入 Node 内置模块；
//  5) 全代码树（除 node_modules/.git）不得存在私钥/密钥缓存文件。
// 运维面板允许出现结构化拒码与发行号（那是它的职责），但同样不允许堆栈/路径/私钥。

import { readdir, readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const TEXT_EXT = new Set(['.js', '.mjs', '.cjs', '.json', '.html', '.css', '.md', '.txt', '.svg']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'test-results', 'playwright-report']);

const RULES = [
  {
    id: 'PRIVATE_KEY_PEM',
    severity: 'blocker',
    // 任何 PEM 私钥块头（EC/RSA/OPENSSH/通用 PRIVATE KEY）
    re: /-----BEGIN (?:EC |RSA |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    scope: 'all-text',
  },
  {
    id: 'PRIVATE_JWK_VALUE',
    severity: 'blocker',
    // JWK 私钥的 d 字段带长 base64 实值（我们只导出公钥 JWK，绝不应出现）
    re: /["']d["']\s*:\s*["'][A-Za-z0-9_-]{24,}["']/,
    scope: 'all-text',
  },
  {
    id: 'ABSOLUTE_SOURCE_PATH',
    severity: 'blocker',
    re: /(?:\/workspace\/|\/home\/node\/|\/home\/runner\/|\/Users\/|file:\/\/\/|[A-Za-z]:\\Users\\)/,
    scope: 'shipped', // 只查会到达公开编译件/公开源码的目录
  },
  {
    id: 'STACK_RENDER_IN_PUBLIC_UI',
    severity: 'blocker',
    // 公开屏与闸机台 UI 源码不得读取/渲染 .stack
    re: /\b(?:err|error|e)\.stack\b/,
    scope: 'ui-source',
  },
  {
    id: 'NODE_BUILTIN_IN_PUBLIC_BUNDLE',
    severity: 'blocker',
    re: /from\s+["']node:(?:fs|path|os|child_process|crypto|net|http|url)["']|require\(["']node:(?:fs|path|os|child_process|crypto|net|http|url)["']\)/,
    scope: 'public-bundle',
  },
];

async function walk(dir, out = []) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    if (ent.isDirectory()) {
      if (SKIP_DIRS.has(ent.name)) continue;
      await walk(path.join(dir, ent.name), out);
    } else if (ent.isFile()) {
      out.push(path.join(dir, ent.name));
    }
  }
  return out;
}

function scopeOf(rel) {
  const norm = rel.split(path.sep).join('/');
  if (norm.startsWith('dist/public/') || norm.startsWith('dist/gate/')) return 'shipped';
  if (norm.startsWith('src/public/') || norm.startsWith('src/gate/')) return 'ui-source';
  if (norm.startsWith('dist/public/app.js') || norm.startsWith('dist/public/ops/ops-panel.js')) return 'public-bundle';
  return 'other';
}

export async function runLeakScan() {
  const findings = [];
  const files = await walk(root);

  for (const file of files) {
    const rel = path.relative(root, file);
    const ext = path.extname(file).toLowerCase();
    const scope = scopeOf(rel);

    // 密钥/缓存文件命名检查（全树，跳过依赖）。
    if (!rel.startsWith('node_modules') && !rel.startsWith('.git')) {
      const base = path.basename(file);
      if (/(^|\/)(id_rsa|id_ed25519)(\.|$)/.test(rel) || /\.pem$/.test(ext) || /private.*key.*\.json$/i.test(base) || rel.includes('.runtime/secrets')) {
        findings.push({ rule: 'SECRET_FILE', severity: 'blocker', file: rel, detail: '疑似私钥文件进入代码树' });
      }
    }

    if (!TEXT_EXT.has(ext)) continue;
    // 跳过构建清单之外的大文件/锁文件？package-lock 不含密钥；仍扫描文本。
    let text;
    try {
      text = await readFile(file, 'utf8');
    } catch {
      continue;
    }

    for (const rule of RULES) {
      if (rule.scope === 'shipped' && !(scope === 'shipped' || scope === 'ui-source' || scope === 'public-bundle')) continue;
      if (rule.scope === 'ui-source' && scope !== 'ui-source') continue;
      if (rule.scope === 'public-bundle' && scope !== 'public-bundle') continue;
      const m = text.match(rule.re);
      if (m) {
        const idx = m.index ?? 0;
        const line = text.slice(0, idx).split('\n').length;
        findings.push({
          rule: rule.id,
          severity: rule.severity,
          file: rel,
          line,
          matched: m[0].slice(0, 80),
        });
      }
    }
  }

  const blockers = findings.filter((f) => f.severity === 'blocker');
  return { ok: blockers.length === 0, findings, scannedFiles: files.length };
}

// 供测试/CI 使用的断言入口。
export async function assertNoLeak() {
  const report = await runLeakScan();
  if (!report.ok) {
    const lines = report.findings.map((f) => `  [${f.rule}] ${f.file}:${f.line ?? '-'} ${f.matched ?? f.detail ?? ''}`).join('\n');
    throw new Error(`公开信息隔离扫描发现 ${report.findings.length} 项问题：\n${lines}`);
  }
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const report = await runLeakScan();
  console.log(`[leak-scan] 扫描 ${report.scannedFiles} 个文件，发现 ${report.findings.length} 项`);
  for (const f of report.findings) {
    console.log(`  [${f.severity}][${f.rule}] ${f.file}:${f.line ?? '-'} ${f.matched ?? f.detail ?? ''}`);
  }
  process.exit(report.ok ? 0 : 1);
}
