// 确定性canonical编码：签名双方必须对同一字节序列负责。
// 规则：对象键按 UTF-16 码元升序、无空白、数组保序、字符串走 JSON 转义。
// 纯 JSON 数据（票包载荷只允许 JSON 类型），不引入任何第三方依赖。

const encoder = new TextEncoder();

export function utf8Bytes(text) {
  return encoder.encode(text);
}

function canonicalString(value) {
  return JSON.stringify(value);
}

export function canonicalize(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'string') return canonicalString(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonicalize: non-finite number');
    return String(value);
  }
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'bigint') return String(value);
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort();
    let out = '{';
    for (let i = 0; i < keys.length; i++) {
      if (i > 0) out += ',';
      const k = keys[i];
      out += canonicalString(k) + ':' + canonicalize(value[k]);
    }
    return out + '}';
  }
  throw new TypeError('canonicalize: unsupported value type ' + t);
}

export function canonicalBytes(value) {
  return utf8Bytes(canonicalize(value));
}

// ---- base64url（浏览器与 Node 20 均有 btoa/atob）----

export function bytesToBase64Url(bytes) {
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(text) {
  const pad = text.length % 4 === 0 ? '' : '='.repeat(4 - (text.length % 4));
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

// 定长比较，避免签名/摘要校验的时序侧信道（本场景虽离线，仍按规范写）。
export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}
