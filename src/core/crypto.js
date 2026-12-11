// 密码学原语：统一使用平台原生 WebCrypto（Node 20 与浏览器一致），
// 不引入任何第三方密码库，保证公开编译件体积可控、行为可离线复现。
// 算法：ECDSA P-256 + SHA-256；签名为 WebCrypto 原生 R||S（64 字节）。

import { canonicalBytes, bytesToBase64Url, base64UrlToBytes, bytesToHex } from './encoding.js';

const subtle = globalThis.crypto?.subtle;
if (!subtle) {
  throw new Error('WebCrypto SubtleCrypto is unavailable in this runtime');
}

const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' };
const HASH = { name: 'SHA-256' };

export async function generateEcdsaKeyPair() {
  return subtle.generateKey(ECDSA, true, ['sign', 'verify']);
}

export async function exportPublicJwk(publicKey) {
  return subtle.exportKey('jwk', publicKey);
}

export async function importPublicJwk(jwk) {
  return subtle.importKey('jwk', jwk, ECDSA, true, ['verify']);
}

// 对任意 JSON 可序列化对象做 canonical 编码后签名，返回 base64url。
export async function signCanonical(privateKey, value) {
  const data = canonicalBytes(value);
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, data);
  return bytesToBase64Url(new Uint8Array(sig));
}

// 验签：任何格式/密码学异常都收敛为 false，由调用方转成结构化拒码。
export async function verifyCanonical(publicKey, value, signatureB64u) {
  try {
    if (typeof signatureB64u !== 'string' || signatureB64u.length === 0) return false;
    const data = canonicalBytes(value);
    const sig = base64UrlToBytes(signatureB64u);
    if (sig.length !== 64) return false; // P-256 raw R||S
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, sig, data);
  } catch {
    return false;
  }
}

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const digest = await subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function nowMs() {
  return globalThis.performance?.now ? Date.now() : Date.now();
}

export function elapsedMs(t0) {
  return Number((performance.now() - t0).toFixed(3));
}
