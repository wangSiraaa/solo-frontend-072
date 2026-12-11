// 本地静态服务器：优先服务构建产物 dist/（公开屏 / 闸机台），
// 未构建时直接服务 src/ 下的 ESM 源码（浏览器原生 ESM + WebCrypto）。
// 用法：node scripts/serve.mjs [port]

import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const port = Number(process.argv[2] ?? process.env.PORT ?? 4173);
const host = process.env.HOST ?? '127.0.0.1';
const built = process.env.ECHO_SERVE_SRC !== '1'
  && existsSync(path.join(root, 'dist/public/index.html'))
  && existsSync(path.join(root, 'dist/gate/gate.html'));

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

// URL 路径 -> 磁盘文件映射（同时支持构建模式与源码模式）。
function resolveFile(urlPath) {
  const u = decodeURIComponent(urlPath.split('?')[0]);
  const clean = path.posix.normalize(u).replace(/^\/+/, '');

  if (built) {
    // 公开屏站点根 = dist/public；闸机台挂在 /gate/ = dist/gate。
    if (clean === '' || clean === 'index.html') return path.join(root, 'dist/public/index.html');
    if (clean === 'gate' || clean === 'gate/' || clean.startsWith('gate/')) {
      const rel = clean === 'gate' || clean === 'gate/' ? 'gate.html' : clean.slice('gate/'.length);
      return safeJoin(path.join(root, 'dist/gate'), rel);
    }
    return safeJoin(path.join(root, 'dist/public'), clean);
  }

  // 源码模式：把整洁 URL 映射到 src 树。
  if (clean === '' || clean === 'index.html') return path.join(root, 'src/public/index.html');
  if (clean === 'app.js') return path.join(root, 'src/public/app.js');
  if (clean === 'styles.css') return path.join(root, 'src/public/styles.css');
  if (clean.startsWith('ops/')) return safeJoin(path.join(root, 'src/public/ops'), clean.slice('ops/'.length));
  if (clean === 'gate' || clean === 'gate/' || clean === 'gate.html') return path.join(root, 'src/gate/gate.html');
  if (clean === 'gate/gate.js') return path.join(root, 'src/gate/gate.js');
  if (clean === 'gate/gate.css') return path.join(root, 'src/gate/gate.css');
  if (clean.startsWith('core/')) return safeJoin(path.join(root, 'src/core'), clean.slice('core/'.length));
  return null;
}

function safeJoin(base, rel) {
  const target = path.resolve(base, rel);
  if (!target.startsWith(base + path.sep) && target !== base) return null;
  return target;
}

const server = createServer(async (req, res) => {
  try {
    const file = resolveFile(req.url ?? '/');
    if (!file || !existsSync(file)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('404 Not Found');
      return;
    }
    const st = await stat(file);
    if (st.isDirectory()) {
      res.writeHead(404);
      res.end('not a file');
      return;
    }
    const data = await readFile(file);
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] ?? 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(data);
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('server error');
  }
});

server.listen(port, host, () => {
  console.log(`[serve] mode=${built ? 'dist (compiled)' : 'src (native ESM)'}`);
  console.log(`[serve] 公开检票屏  http://${host}:${port}/`);
  console.log(`[serve] 闸机放行台  http://${host}:${port}/gate`);
});

export { server };
