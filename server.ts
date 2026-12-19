import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import dns from 'node:dns/promises';
import net from 'node:net';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const MAX_REDIRECTS = 5;
const FETCH_TIMEOUT_MS = 12_000;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MB for non-streamed docs
const FORTY_EIGHT_HOURS_MS = 48 * 60 * 60 * 1000;
const MAX_LOG_ENTRIES = 60;
const DNS_CACHE_TTL_MS = 5 * 60 * 1000;
const ASSET_CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_ASSET_CACHE_BYTES = 32 * 1024 * 1024;
const MAX_SINGLE_CACHED_ASSET_BYTES = 2 * 1024 * 1024;
const MAX_VAULT_ENTRIES = 12_000;

const STANDARD_USER_AGENT =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const NEUTRAL_FAVICON =
  'data:image/svg+xml,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0f172a"/><path d="M9 20l7-10 7 10h-4l-3-4.5L13 20z" fill="#3b82f6"/></svg>'
  );

type ProxyMode = 'strict' | 'interactive';

interface VaultEntry {
  url: string;
  originalMethodHint?: 'GET' | 'POST';
}

interface AccessLogEntry {
  id: string;
  timestamp: string;
  createdAt: number;
  truncatedIp: string;
  hostname: string;
  status: number;
  contentType: string;
  rewrittenLinks: number;
}

interface CachedDnsEntry {
  expiresAt: number;
  allowed: boolean;
  reason?: string;
}

interface CachedAssetEntry {
  expiresAt: number;
  status: number;
  contentType: string;
  body: Buffer;
}

const accessLogs: AccessLogEntry[] = [];
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
const dnsCache = new Map<string, CachedDnsEntry>();
const assetCache = new Map<string, CachedAssetEntry>();
let assetCacheBytes = 0;

// Opaque server-side URL vault: browser NEVER sees plaintext URLs or decodable Base64
const vaultIdToEntry = new Map<string, VaultEntry>();
const urlToVaultId = new Map<string, string>();

const STRIPPED_RESPONSE_HEADERS = new Set([
  'x-frame-options',
  'content-security-policy',
  'content-security-policy-report-only',
  'set-cookie',
  'strict-transport-security',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'content-encoding',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
]);

function buildStrictCsp(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "media-src 'self' data: blob:",
    "font-src 'self' data:",
    "form-action 'self'",
    "frame-src 'self'",
    "base-uri 'self'",
    "connect-src 'none'",
    "object-src 'none'",
    "worker-src 'none'",
  ].join('; ');
}

const INTERACTIVE_SERVER_ONLY_CSP = [
  "default-src 'self' data: blob: 'unsafe-inline' 'unsafe-eval'",
  "connect-src 'self' data: blob:",
  "img-src 'self' data: blob:",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self' data:",
  "media-src 'self' data: blob:",
  "frame-src 'self'",
  "child-src 'self' blob:",
  "worker-src 'self' blob:",
  "form-action 'self'",
  "base-uri 'self'",
  "object-src 'self'",
].join('; ');

function registerVaultUrl(url: string, originalMethodHint?: 'GET' | 'POST'): string {
  const key = originalMethodHint ? `${originalMethodHint}:${url}` : url;
  const existing = urlToVaultId.get(key);
  if (existing && vaultIdToEntry.has(existing)) {
    return existing;
  }

  if (vaultIdToEntry.size >= MAX_VAULT_ENTRIES) {
    const pruneCount = 2000;
    let removed = 0;
    for (const [k, v] of vaultIdToEntry.entries()) {
      vaultIdToEntry.delete(k);
      const revKey = v.originalMethodHint ? `${v.originalMethodHint}:${v.url}` : v.url;
      urlToVaultId.delete(revKey);
      removed += 1;
      if (removed >= pruneCount) break;
    }
  }

  let id = '';
  do {
    id = String(crypto.randomInt(100_000_000_000, 999_999_999_999));
  } while (vaultIdToEntry.has(id));

  vaultIdToEntry.set(id, { url, originalMethodHint });
  urlToVaultId.set(key, id);
  return id;
}

function resolveVaultId(id: string): VaultEntry | null {
  if (!id || !/^\d{6,16}$/.test(id)) return null;
  return vaultIdToEntry.get(id) || null;
}

function decodeLegacyToken(token: string): string | null {
  try {
    if (!token || token.length > 4096 || !/^[A-Za-z0-9\-_]+$/.test(token)) {
      return null;
    }
    const decoded = Buffer.from(token, 'base64url').toString('utf8');
    if (!decoded || decoded.length > 2048) return null;
    return decoded;
  } catch {
    return null;
  }
}

function resolveUserLaunchInput(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) return 'https://example.com/';
  if (/^https?:\/\//i.test(trimmed)) {
    return new URL(trimmed).toString();
  }
  const looksLikeDomain =
    !/\s/.test(trimmed) && /^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#].*)?$/i.test(trimmed);
  if (looksLikeDomain) {
    return new URL(`https://${trimmed}`).toString();
  }
  return `https://html.duckduckgo.com/html/?q=${encodeURIComponent(trimmed)}`;
}

function prefixForMode(mode: ProxyMode): '/r' | '/i' {
  return mode === 'interactive' ? '/i' : '/r';
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function safeJsonScript(value: unknown): string {
  return JSON.stringify(value).replace(/<\//g, '<\\/');
}

function truncateIp(rawIp: string | undefined): string {
  if (!rawIp) return '0.0.x.x';
  const ip = rawIp.split(',')[0].trim().replace(/^::ffff:/, '');
  if (net.isIPv4(ip)) {
    const parts = ip.split('.');
    return `${parts[0]}.${parts[1]}.x.x`;
  }
  if (net.isIPv6(ip)) {
    const parts = ip.split(':');
    return `${parts.slice(0, 2).join(':')}:xxxx::`;
  }
  return '0.0.x.x';
}

function pruneLogs(): void {
  const cutoff = Date.now() - FORTY_EIGHT_HOURS_MS;
  while (accessLogs.length > 0 && accessLogs[accessLogs.length - 1].createdAt < cutoff) {
    accessLogs.pop();
  }
  if (accessLogs.length > MAX_LOG_ENTRIES) {
    accessLogs.length = MAX_LOG_ENTRIES;
  }
}

function recordAccessLog(
  req: Request,
  hostname: string,
  status: number,
  contentType: string,
  rewrittenLinks: number
): void {
  pruneLogs();
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = typeof forwarded === 'string' ? forwarded : req.socket.remoteAddress;
  const now = Date.now();
  accessLogs.unshift({
    id: `${now}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date(now).toISOString(),
    createdAt: now,
    truncatedIp: truncateIp(rawIp),
    hostname,
    status,
    contentType: contentType.split(';')[0].trim() || 'unknown',
    rewrittenLinks,
  });
  if (accessLogs.length > MAX_LOG_ENTRIES) {
    accessLogs.length = MAX_LOG_ENTRIES;
  }
}

function getCachedAsset(key: string): CachedAssetEntry | null {
  const entry = assetCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) {
    assetCacheBytes -= entry.body.byteLength;
    assetCache.delete(key);
    return null;
  }
  return entry;
}

function setCachedAsset(key: string, entry: CachedAssetEntry): void {
  if (entry.body.byteLength > MAX_SINGLE_CACHED_ASSET_BYTES) return;
  while (assetCacheBytes + entry.body.byteLength > MAX_ASSET_CACHE_BYTES && assetCache.size > 0) {
    const oldestKey = assetCache.keys().next().value;
    if (!oldestKey) break;
    const old = assetCache.get(oldestKey);
    if (old) assetCacheBytes -= old.body.byteLength;
    assetCache.delete(oldestKey);
  }
  const existing = assetCache.get(key);
  if (existing) {
    assetCacheBytes -= existing.body.byteLength;
  }
  assetCache.set(key, entry);
  assetCacheBytes += entry.body.byteLength;
}

function isCacheableContentType(contentType: string): boolean {
  return (
    contentType.includes('text/css') ||
    contentType.includes('javascript') ||
    contentType.includes('image/') ||
    contentType.includes('font/') ||
    contentType.includes('application/woff')
  );
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && parts[2] === 0) return true;
  if (a === 192 && b === 0 && parts[2] === 2) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && parts[2] === 100) return true;
  if (a === 203 && b === 0 && parts[2] === 113) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedIpv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().split('%')[0];
  if (ip === '::' || ip === '::1') return true;
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) return isBlockedIpv4(mapped);
    return true;
  }
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
  if (
    ip.startsWith('fe8') ||
    ip.startsWith('fe9') ||
    ip.startsWith('fea') ||
    ip.startsWith('feb')
  ) {
    return true;
  }
  if (ip.startsWith('ff')) return true;
  return false;
}

function isBlockedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) return isBlockedIpv4(ip);
  if (version === 6) return isBlockedIpv6(ip);
  return true;
}

function isBlockedHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan')) return true;
  if (h === 'metadata.google.internal' || h === 'metadata') return true;
  if (h === '[::1]' || h === '0.0.0.0') return true;
  return false;
}

async function validatePublicUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Please enter a valid http:// or https:// web address.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only public http:// and https:// web addresses are supported.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('URLs containing embedded credentials are blocked.');
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isBlockedHostname(host)) {
    throw new Error('Local, internal, and metadata addresses cannot be proxied.');
  }

  if (net.isIP(host)) {
    if (isBlockedIp(host)) {
      throw new Error('Private or loopback IP addresses cannot be proxied.');
    }
    return parsed;
  }

  const cached = dnsCache.get(host);
  if (cached && cached.expiresAt > Date.now()) {
    if (!cached.allowed) {
      throw new Error(cached.reason || 'Requested destination cannot be proxied.');
    }
    return parsed;
  }

  let records;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw new Error('Could not resolve destination domain. Check the spelling and try again.');
  }

  if (!records || records.length === 0) {
    throw new Error('Destination domain returned no reachable public address.');
  }

  for (const record of records) {
    if (isBlockedIp(record.address)) {
      const reason = 'Destination resolves to a private or restricted network address.';
      dnsCache.set(host, { expiresAt: Date.now() + 60_000, allowed: false, reason });
      throw new Error(reason);
    }
  }

  if (dnsCache.size > 500) {
    dnsCache.clear();
  }
  dnsCache.set(host, { expiresAt: Date.now() + DNS_CACHE_TTL_MS, allowed: true });
  return parsed;
}

interface OutboundFetchResult {
  response: globalThis.Response;
  finalUrl: URL;
  redirectChain: string[];
  outboundHeaders: Record<string, string>;
  strippedHeaders: string[];
  latencyMs: number;
}

async function safeProxyFetch(
  initialUrl: string,
  method: string = 'GET',
  body?: string,
  contentTypeHeader?: string,
  rangeHeader?: string
): Promise<OutboundFetchResult> {
  const start = Date.now();
  let currentUrl = await validatePublicUrl(initialUrl);
  let currentMethod = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(
    method.toUpperCase()
  )
    ? method.toUpperCase()
    : 'GET';
  let currentBody = body;
  const redirectChain: string[] = [];

  const outboundHeaders: Record<string, string> = {
    'User-Agent': STANDARD_USER_AGENT,
    Accept: rangeHeader
      ? '*/*'
      : 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
  };

  if (rangeHeader) {
    outboundHeaders['Range'] = rangeHeader;
  } else {
    outboundHeaders['Upgrade-Insecure-Requests'] = '1';
    outboundHeaders['Sec-Fetch-Dest'] = 'document';
    outboundHeaders['Sec-Fetch-Mode'] = 'navigate';
    outboundHeaders['Sec-Fetch-Site'] = 'none';
    outboundHeaders['Sec-Fetch-User'] = '?1';
  }

  if (currentMethod !== 'GET' && currentMethod !== 'HEAD' && contentTypeHeader) {
    outboundHeaders['Content-Type'] = contentTypeHeader;
  }

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

    let res: globalThis.Response;
    try {
      res = await fetch(currentUrl.toString(), {
        method: currentMethod,
        headers: outboundHeaders,
        body: currentMethod !== 'GET' && currentMethod !== 'HEAD' ? currentBody : undefined,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      if (err instanceof Error && err.name === 'AbortError') {
        throw new Error('Timed out waiting for destination server after 12 seconds.');
      }
      throw new Error('Failed to connect to destination server.');
    }
    clearTimeout(timer);

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) {
        break;
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error('Too many redirects from destination site.');
      }
      const nextUrl = new URL(location, currentUrl);
      redirectChain.push(`${res.status} -> vault`);
      currentUrl = await validatePublicUrl(nextUrl.toString());
      if (res.status === 301 || res.status === 302 || res.status === 303) {
        currentMethod = 'GET';
        currentBody = undefined;
        delete outboundHeaders['Content-Type'];
      }
      continue;
    }

    const strippedHeaders: string[] = [];
    res.headers.forEach((_val, key) => {
      if (STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        strippedHeaders.push(key);
      }
    });

    return {
      response: res,
      finalUrl: currentUrl,
      redirectChain,
      outboundHeaders,
      strippedHeaders,
      latencyMs: Date.now() - start,
    };
  }

  throw new Error('Redirect limit reached.');
}

async function readBodyLimited(res: globalThis.Response): Promise<Buffer> {
  if (!res.body) {
    return Buffer.alloc(0);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new Error('Response exceeded the 8 MB proxy page limit.');
      }
      chunks.push(value);
    }
  }

  return Buffer.concat(chunks);
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&#0*38;/g, '&')
    .replace(/&#x0*26;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;/g, "'")
    .replace(/&apos;/gi, "'");
}

// Rewrites any absolute or relative URL to an opaque numeric vault ID (/r/482910384712)
function toVaultPath(
  raw: string,
  baseUrl: URL,
  prefix: '/r' | '/i',
  methodHint?: 'GET' | 'POST'
): string | null {
  const trimmed = decodeHtmlEntities(raw.trim());
  if (!trimmed) return null;
  if (
    trimmed.startsWith('#') ||
    trimmed.startsWith('javascript:') ||
    trimmed.startsWith('mailto:') ||
    trimmed.startsWith('tel:') ||
    trimmed.startsWith('data:') ||
    trimmed.startsWith('blob:') ||
    trimmed.startsWith('about:')
  ) {
    return null;
  }
  if (trimmed.startsWith('/r/') || trimmed.startsWith('/i/') || trimmed === '/go') return null;

  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return null;
    }
    const id = registerVaultUrl(resolved.toString(), methodHint);
    return `${prefix}/${id}`;
  } catch {
    return null;
  }
}

function rewriteCss(
  css: string,
  baseUrl: URL,
  prefix: '/r' | '/i'
): { css: string; count: number } {
  let count = 0;
  let result = css.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (match, quote, rawUrl) => {
    const proxied = toVaultPath(rawUrl, baseUrl, prefix);
    if (!proxied) return match;
    count += 1;
    const q = quote || '';
    return `url(${q}${proxied}${q})`;
  });

  result = result.replace(/@import\s+(['"])([^'"]+)\1/gi, (match, quote, rawUrl) => {
    const proxied = toVaultPath(rawUrl, baseUrl, prefix);
    if (!proxied) return match;
    count += 1;
    return `@import ${quote}${proxied}${quote}`;
  });

  return { css: result, count };
}

function rewriteSrcset(
  srcset: string,
  baseUrl: URL,
  prefix: '/r' | '/i'
): { srcset: string; count: number } {
  let count = 0;
  const parts = srcset.split(',').map((entry) => {
    const trimmed = entry.trim();
    if (!trimmed) return entry;
    const spaceIdx = trimmed.search(/\s/);
    if (spaceIdx === -1) {
      const proxied = toVaultPath(trimmed, baseUrl, prefix);
      if (proxied) {
        count += 1;
        return proxied;
      }
      return trimmed;
    }
    const urlPart = trimmed.slice(0, spaceIdx);
    const descPart = trimmed.slice(spaceIdx + 1).trim();
    const proxied = toVaultPath(urlPart, baseUrl, prefix);
    if (proxied) {
      count += 1;
      return `${proxied} ${descPart}`;
    }
    return trimmed;
  });
  return { srcset: parts.join(', '), count };
}

function rewriteM3u8(
  manifest: string,
  baseUrl: URL,
  prefix: '/r' | '/i'
): { manifest: string; count: number } {
  let count = 0;
  const lines = manifest.split(/\r?\n/).map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    if (trimmed.startsWith('#')) {
      return line.replace(/URI="([^"]+)"/gi, (match, rawUri) => {
        const proxied = toVaultPath(rawUri, baseUrl, prefix);
        if (!proxied) return match;
        count += 1;
        return `URI="${proxied}"`;
      });
    }
    const proxied = toVaultPath(trimmed, baseUrl, prefix);
    if (!proxied) return line;
    count += 1;
    return proxied;
  });
  return { manifest: lines.join('\n'), count };
}

function rewriteMpd(
  manifest: string,
  baseUrl: URL,
  prefix: '/r' | '/i'
): { manifest: string; count: number } {
  let count = 0;
  let out = manifest.replace(
    /(<BaseURL\b[^>]*>)([^<]+)(<\/BaseURL>)/gi,
    (match, open, rawUrl, close) => {
      const proxied = toVaultPath(rawUrl, baseUrl, prefix);
      if (!proxied) return match;
      count += 1;
      return `${open}${proxied}${close}`;
    }
  );
  out = out.replace(
    /(\b(?:initialization|media|sourceURL)\s*=\s*)(["'])([^"']+)\2/gi,
    (match, attr, quote, rawUrl) => {
      if (/\$[A-Za-z0-9_]+\$/.test(rawUrl)) return match;
      const proxied = toVaultPath(rawUrl, baseUrl, prefix);
      if (!proxied) return match;
      count += 1;
      return `${attr}${quote}${proxied}${quote}`;
    }
  );
  return { manifest: out, count };
}

function rewriteJsImports(
  js: string,
  baseUrl: URL,
  prefix: '/r' | '/i'
): { js: string; count: number } {
  let count = 0;
  const out = js.replace(
    /(\b(?:import|export)\s+(?:[^'"]*?\s+from\s+)?)(["'])(https?:\/\/[^"']+)\2/g,
    (match, lead, quote, rawUrl) => {
      const proxied = toVaultPath(rawUrl, baseUrl, prefix);
      if (!proxied) return match;
      count += 1;
      return `${lead}${quote}${proxied}${quote}`;
    }
  );
  return { js: out, count };
}

function buildInteractiveHeadHelper(baseUrl: URL, prefix: '/r' | '/i', sessionId: string): string {
  const safePrefix = safeJsonScript(prefix);
  const safeSession = safeJsonScript(sessionId);
  const safeOrigin = safeJsonScript(baseUrl.origin);

  return `<meta name="referrer" content="no-referrer" />
<meta http-equiv="x-dns-prefetch-control" content="off" />
<script data-tb-injected="1">
(function(){
  var TB_PREFIX = ${safePrefix};
  var TB_ID = ${safeSession};
  var TB_BASE = ${safeOrigin};

  function routeServerUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || trimmed.charAt(0) === "#" || /^(javascript|mailto|tel|data|blob|about):/i.test(trimmed)) return null;
    if (trimmed.indexOf("/r/") === 0 || trimmed.indexOf("/i/") === 0 || trimmed === "/go" || trimmed === "/") return trimmed;
    try {
      var resolved = new URL(trimmed, TB_BASE);
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
      return "/go?m=" + (TB_PREFIX === "/i" ? "i" : "r") + "&u=" + encodeURIComponent(btoa(unescape(encodeURIComponent(resolved.toString()))));
    } catch (e) { return null; }
  }

  // Block device-side bypass channels
  try {
    var blocked = function() {
      throw new DOMException("Blocked by TrickyBird server-only mode.", "SecurityError");
    };
    if ("RTCPeerConnection" in window) window.RTCPeerConnection = blocked;
    if ("webkitRTCPeerConnection" in window) window.webkitRTCPeerConnection = blocked;
    if ("mozRTCPeerConnection" in window) window.mozRTCPeerConnection = blocked;
    if ("WebSocket" in window) window.WebSocket = blocked;
    if ("EventSource" in window) window.EventSource = blocked;
    if (navigator.serviceWorker && navigator.serviceWorker.register) {
      navigator.serviceWorker.register = function() {
        return Promise.reject(new DOMException("Blocked by TrickyBird.", "SecurityError"));
      };
    }
  } catch (e) {}

  try {
    if (window.fetch) {
      var origFetch = window.fetch.bind(window);
      window.fetch = function(input, init) {
        try {
          if (typeof input === "string" || input instanceof URL) {
            var next = routeServerUrl(String(input));
            if (next) input = next;
          }
        } catch (e) {}
        return origFetch(input, init);
      };
    }
  } catch (e) {}

  try {
    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
      try {
        var next = routeServerUrl(String(url));
        if (next) arguments[1] = next;
      } catch (e) {}
      return origOpen.apply(this, arguments);
    };
  } catch (e) {}

  try {
    if (navigator.sendBeacon) {
      var origBeacon = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function(url, data) {
        var next = routeServerUrl(String(url));
        return next ? origBeacon(next, data) : false;
      };
    }
  } catch (e) {}

  try {
    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function(name, value) {
      try {
        var low = String(name).toLowerCase();
        if (low === "ping") return;
        if (low === "src" || low === "href" || low === "action" || low === "poster" || low === "data") {
          var next = routeServerUrl(String(value));
          if (next) value = next;
        }
      } catch (e) {}
      return origSetAttr.call(this, name, value);
    };
  } catch (e) {}

  try {
    var patchProp = function(ctor, prop) {
      if (!ctor || !ctor.prototype) return;
      var desc = Object.getOwnPropertyDescriptor(ctor.prototype, prop);
      if (!desc || !desc.set || !desc.configurable) return;
      Object.defineProperty(ctor.prototype, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: function(val) {
          try {
            var next = routeServerUrl(String(val));
            if (next) return desc.set.call(this, next);
          } catch (e) {}
          return desc.set.call(this, val);
        }
      });
    };
    patchProp(window.HTMLImageElement, "src");
    patchProp(window.HTMLScriptElement, "src");
    patchProp(window.HTMLMediaElement, "src");
    patchProp(window.HTMLVideoElement, "poster");
    patchProp(window.HTMLSourceElement, "src");
    patchProp(window.HTMLTrackElement, "src");
    patchProp(window.HTMLIFrameElement, "src");
    patchProp(window.HTMLLinkElement, "href");
    patchProp(window.HTMLAnchorElement, "href");
    patchProp(window.HTMLFormElement, "action");
  } catch (e) {}
})();
</script>`;
}

interface ToolbarMeta {
  sessionId: string;
  mode: ProxyMode;
  statusCode: number;
  latencyMs: number;
  rewrittenCount: number;
  strippedScriptsCount: number;
  strippedHeaders: string[];
  nonce: string;
}

function buildFloatingToolbarScript(meta: ToolbarMeta): string {
  const payload = safeJsonScript(meta);
  const nonceAttr = meta.mode === 'strict' ? ` nonce="${meta.nonce}"` : '';
  const switchMode = meta.mode === 'strict' ? 'interactive' : 'strict';
  const switchPath = `/${switchMode === 'interactive' ? 'i' : 'r'}/${meta.sessionId}`;

  return `<script${nonceAttr} data-tb-toolbar="1">
(function(){
  if (window.top !== window.self) return;
  if (document.getElementById("trickybird-toolbar-host")) return;
  var META = ${payload};
  var SWITCH_PATH = ${safeJsonScript(switchPath)};

  function mount() {
    if (!document.body || document.getElementById("trickybird-toolbar-host")) return;
    var host = document.createElement("div");
    host.id = "trickybird-toolbar-host";
    host.style.cssText = "all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;display:block;";
    var shadow = host.attachShadow({ mode: "open" });

    var barH = 44;
    var origPadTop = parseFloat(window.getComputedStyle(document.body).marginTop || "0") || 0;
    document.body.style.marginTop = (origPadTop + barH) + "px";

    var style = document.createElement("style");
    style.textContent = [
      "*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}",
      ".bar{height:44px;background:#f8fafc;border-bottom:1px solid #cbd5e1;display:flex;align-items:center;gap:8px;padding:0 12px;color:#0f172a;font-size:13px}",
      ".brand{font-weight:700;color:#0f172a;text-decoration:none;white-space:nowrap;font-size:14px;padding:0 4px}",
      ".brand:hover{color:#0b5fff}",
      ".btn{height:28px;padding:0 9px;border:1px solid #cbd5e1;background:#fff;border-radius:7px;color:#334155;font-size:12px;font-weight:500;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;white-space:nowrap;text-decoration:none}",
      ".btn:hover{background:#f1f5f9;color:#0f172a}",
      ".btn-strict{background:#0f172a;color:#fff;border-color:#0f172a}",
      ".btn-strict:hover{background:#1e293b;color:#fff}",
      ".form{flex:1;min-width:120px;display:flex;gap:6px;margin:0}",
      ".inp{flex:1;height:28px;border:1px solid #cbd5e1;background:#fff;border-radius:7px;padding:0 10px;font-size:12px;font-family:ui-monospace,SFMono-Regular,monospace;color:#0f172a;min-width:0}",
      ".inp:focus{outline:none;border-color:#0b5fff}",
      ".go{height:28px;padding:0 12px;border:none;background:#0b5fff;color:#fff;border-radius:7px;font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap}",
      ".go:hover{background:#0847c4}",
      ".meta{font-family:ui-monospace,SFMono-Regular,monospace;font-size:11px;color:#64748b;white-space:nowrap}",
      ".panel{position:fixed;top:44px;right:12px;width:330px;max-width:calc(100vw - 24px);background:#fff;border:1px solid #cbd5e1;border-top:none;border-radius:0 0 10px 10px;padding:12px;box-shadow:0 8px 24px rgba(15,23,42,.12);font-size:12px;color:#334155}",
      ".kv{font-family:ui-monospace,SFMono-Regular,monospace;font-size:11px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:8px;margin-top:6px;word-break:break-all;color:#0f172a}",
      ".pill{position:fixed;top:8px;right:8px;height:28px;padding:0 10px;background:#0f172a;color:#fff;border:none;border-radius:7px;font-size:11px;font-weight:600;cursor:pointer;opacity:.85}",
      ".pill:hover{opacity:1}",
      "@media(max-width:680px){.meta,.hide-sm{display:none}}"
    ].join("");
    shadow.appendChild(style);

    var bar = document.createElement("div");
    bar.className = "bar";

    var brand = document.createElement("a");
    brand.className = "brand";
    brand.href = "/";
    brand.textContent = "TrickyBird";
    bar.appendChild(brand);

    var backBtn = document.createElement("button");
    backBtn.className = "btn hide-sm";
    backBtn.type = "button";
    backBtn.title = "Back";
    backBtn.textContent = "←";
    backBtn.onclick = function(){ history.back(); };
    bar.appendChild(backBtn);

    var reloadBtn = document.createElement("button");
    reloadBtn.className = "btn hide-sm";
    reloadBtn.type = "button";
    reloadBtn.title = "Reload";
    reloadBtn.textContent = "↻";
    reloadBtn.onclick = function(){ location.reload(); };
    bar.appendChild(reloadBtn);

    // Pure POST /go form — target URL NEVER enters browser address bar or history
    var form = document.createElement("form");
    form.className = "form";
    form.method = "POST";
    form.action = "/go";
    var modeField = document.createElement("input");
    modeField.type = "hidden";
    modeField.name = "mode";
    modeField.value = META.mode;
    var input = document.createElement("input");
    input.className = "inp";
    input.type = "text";
    input.name = "q";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = "Session #" + META.sessionId + " · type URL or search";
    var goBtn = document.createElement("button");
    goBtn.className = "go";
    goBtn.type = "submit";
    goBtn.textContent = "Go";
    form.appendChild(modeField);
    form.appendChild(input);
    form.appendChild(goBtn);
    bar.appendChild(form);

    var info = document.createElement("span");
    info.className = "meta";
    info.textContent = "#" + META.sessionId + " · " + META.latencyMs + "ms";
    bar.appendChild(info);

    var modeLink = document.createElement("a");
    modeLink.className = META.mode === "strict" ? "btn btn-strict hide-sm" : "btn hide-sm";
    modeLink.href = SWITCH_PATH;
    modeLink.title = META.mode === "strict" ? "Zero target JS active — click for Interactive mode" : "Interactive mode — click for Strict Server mode";
    modeLink.textContent = META.mode === "strict" ? "Strict" : "Interactive";
    bar.appendChild(modeLink);

    var inspectPanel = null;
    var inspectBtn = document.createElement("button");
    inspectBtn.className = "btn";
    inspectBtn.type = "button";
    inspectBtn.textContent = "Proof";
    inspectBtn.onclick = function(){
      if (inspectPanel) {
        inspectPanel.remove();
        inspectPanel = null;
        return;
      }
      inspectPanel = document.createElement("div");
      inspectPanel.className = "panel";
      var title = document.createElement("div");
      title.style.fontWeight = "600";
      title.textContent = "Opaque Server Session Proof";
      var kv1 = document.createElement("div");
      kv1.className = "kv";
      kv1.textContent = "Session ID: /" + (META.mode === "strict" ? "r" : "i") + "/" + META.sessionId + " (zero plaintext or base64 URLs)";
      var kv2 = document.createElement("div");
      kv2.className = "kv";
      kv2.textContent = "HTTP " + META.statusCode + " · " + META.rewrittenCount + " links vaulted · " + META.latencyMs + " ms";
      var kv3 = document.createElement("div");
      kv3.className = "kv";
      kv3.textContent = META.mode === "strict"
        ? "Strict Server Mode: " + META.strippedScriptsCount + " target scripts stripped · connect-src 'none' · zero target JS runs on your device"
        : "Interactive Mode: default-src 'self' · WebRTC/WS/SW blocked";
      inspectPanel.appendChild(title);
      inspectPanel.appendChild(kv1);
      inspectPanel.appendChild(kv2);
      inspectPanel.appendChild(kv3);
      shadow.appendChild(inspectPanel);
    };
    bar.appendChild(inspectBtn);

    var hideBtn = document.createElement("button");
    hideBtn.className = "btn";
    hideBtn.type = "button";
    hideBtn.title = "Hide toolbar";
    hideBtn.textContent = "×";

    var showPill = document.createElement("button");
    showPill.className = "pill";
    showPill.type = "button";
    showPill.textContent = "TB";
    showPill.style.display = "none";

    hideBtn.onclick = function(){
      bar.style.display = "none";
      if (inspectPanel) { inspectPanel.remove(); inspectPanel = null; }
      document.body.style.marginTop = origPadTop + "px";
      showPill.style.display = "block";
    };
    showPill.onclick = function(){
      bar.style.display = "flex";
      document.body.style.marginTop = (origPadTop + barH) + "px";
      showPill.style.display = "none";
    };
    bar.appendChild(hideBtn);

    shadow.appendChild(bar);
    shadow.appendChild(showPill);
    document.documentElement.appendChild(host);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  } else {
    mount();
  }
})();
</script>`;
}

function rewriteHtml(
  html: string,
  baseUrl: URL,
  mode: ProxyMode,
  sessionId: string,
  toolbarMeta?: ToolbarMeta
): { html: string; rewrittenCount: number; strippedScriptsCount: number } {
  const prefix = prefixForMode(mode);
  let rewrittenCount = 0;
  let strippedScriptsCount = 0;
  let out = html;

  // Strip restrictive meta CSP / X-Frame-Options / refresh tags
  out = out.replace(
    /<meta[^>]+http-equiv\s*=\s*["']?(content-security-policy|x-frame-options|refresh)["']?[^>]*>/gi,
    ''
  );

  // Strip dns-prefetch, preconnect, prefetch, prerender, modulepreload, and third-party icons
  out = out.replace(
    /<link\b[^>]*\brel\s*=\s*["']?(?:dns-prefetch|preconnect|prefetch|prerender|modulepreload|icon|shortcut icon|apple-touch-icon)["']?[^>]*>/gi,
    ''
  );

  // Neutralize <title> so OS window titles & browser history never reveal the destination site
  out = out.replace(/<title\b[^>]*>[\s\S]*?<\/title>/gi, '<title>TrickyBird</title>');

  // Strip integrity, crossorigin, and click-tracking ping attributes
  out = out.replace(/\s+integrity\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  out = out.replace(/\s+crossorigin(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?/gi, '');
  out = out.replace(/\s+ping\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');

  // Strip <base> tag so relative paths resolve against our opaque vault routes
  out = out.replace(/<base\b[^>]*>/gi, '');

  // Strict Server Mode: eliminate ALL third-party JS & inline handlers on the server
  if (mode === 'strict') {
    out = out.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, () => {
      strippedScriptsCount += 1;
      return '';
    });
    // Unwrap <noscript> so sites display their static HTML fallback content
    out = out.replace(/<\/?noscript\b[^>]*>/gi, '');
    // Strip inline event handler attributes (onclick=, onload=, onerror=, etc.)
    out = out.replace(/\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  }

  // Rewrite srcset attributes to opaque numeric vault IDs
  out = out.replace(
    /(\bsrcset\s*=\s*)(["'])([^"']+)\2/gi,
    (match, attr, quote, val) => {
      const { srcset, count } = rewriteSrcset(val, baseUrl, prefix);
      if (count === 0) return match;
      rewrittenCount += count;
      return `${attr}${quote}${srcset}${quote}`;
    }
  );

  // Rewrite <form> tags: convert GET forms in Strict Mode to POST /r/<id> so queries NEVER leak into URL bar
  out = out.replace(/<form\b([^>]*)>/gi, (_match, rawAttrs) => {
    let attrs = rawAttrs;
    const actionMatch = attrs.match(/\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i);
    const methodMatch = attrs.match(/\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i);
    const rawAction = actionMatch ? (actionMatch[1] ?? actionMatch[2] ?? actionMatch[3] ?? '') : '';
    const originalMethod = (
      methodMatch ? (methodMatch[1] ?? methodMatch[2] ?? methodMatch[3] ?? 'GET') : 'GET'
    ).toUpperCase() === 'POST'
      ? 'POST'
      : 'GET';

    const resolvedRaw = rawAction.trim() ? rawAction.trim() : baseUrl.toString();
    const proxiedAction = toVaultPath(resolvedRaw, baseUrl, prefix, originalMethod);
    if (!proxiedAction) return `<form${attrs}>`;
    rewrittenCount += 1;

    attrs = attrs.replace(/\s+\baction\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, '');
    attrs = attrs.replace(/\s+\bmethod\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, '');
    return `<form${attrs} method="POST" action="${proxiedAction}">`;
  });

  // Rewrite quoted href, src, poster, data-src, data, background attributes to opaque vault IDs
  out = out.replace(
    /(\b(?:href|src|poster|data-src|data|background)\s*=\s*)(["'])([^"']+)\2/gi,
    (match, attr, quote, val) => {
      const proxied = toVaultPath(val, baseUrl, prefix);
      if (!proxied) return match;
      rewrittenCount += 1;
      return `${attr}${quote}${proxied}${quote}`;
    }
  );

  // Rewrite unquoted href=..., src=..., action=... attributes
  out = out.replace(
    /(\b(?:href|src|action)\s*=\s*)([^\s"'=<>`]+)/gi,
    (match, attr, val) => {
      const proxied = toVaultPath(val, baseUrl, prefix);
      if (!proxied) return match;
      rewrittenCount += 1;
      return `${attr}"${proxied}"`;
    }
  );

  // Rewrite inline <style> blocks
  out = out.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_m, open, content, close) => {
      const { css, count } = rewriteCss(content, baseUrl, prefix);
      rewrittenCount += count;
      return `${open}${css}${close}`;
    }
  );

  // Rewrite inline style="..." url(...) rules
  out = out.replace(
    /(\bstyle\s*=\s*)(["'])([^"']*url\([^)]*\)[^"']*)\2/gi,
    (_m, attr, quote, content) => {
      const { css, count } = rewriteCss(content, baseUrl, prefix);
      rewrittenCount += count;
      return `${attr}${quote}${css}${quote}`;
    }
  );

  // Stamp opaque session attribute on <html> (no plaintext hostname leaked into DOM)
  if (/<html\b[^>]*>/i.test(out)) {
    out = out.replace(/<html\b([^>]*)>/i, (_m, attrs) => {
      const cleaned = attrs
        .replace(/\s+data-tb-host\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
        .replace(/\s+data-tb-session\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi);
      return `<html${cleaned} data-tb-session="${sessionId}">`;
    });
  } else {
    out = `<!doctype html><html data-tb-session="${sessionId}"><head></head><body>${out}</body></html>`;
  }

  // Head isolation tags: neutral favicon, no-referrer, dns-prefetch off
  // In Strict Mode, add a tiny safeguard so JS-gated fade-in pages never get stuck invisible/black.
  const strictSafeStyle = `<style data-tb-safe="1">html,body{opacity:1!important;visibility:visible!important;}</style>`;
  const headInject =
    mode === 'strict'
      ? `<meta name="referrer" content="no-referrer" />
<meta http-equiv="x-dns-prefetch-control" content="off" />
<link rel="icon" href="${NEUTRAL_FAVICON}" />
${strictSafeStyle}`
      : `<link rel="icon" href="${NEUTRAL_FAVICON}" />
${buildInteractiveHeadHelper(baseUrl, prefix, sessionId)}`;

  if (/<head\b[^>]*>/i.test(out)) {
    out = out.replace(/<head\b([^>]*)>/i, `<head$1>\n${headInject}`);
  } else if (/<html\b[^>]*>/i.test(out)) {
    out = out.replace(/<html\b([^>]*)>/i, `<html$1><head>${headInject}</head>`);
  } else {
    out = `${headInject}\n${out}`;
  }

  // Detect JS-only SPA shells or dark splash curtains that render pure black/blank in Strict Mode
  if (mode === 'strict' && strippedScriptsCount > 0) {
    const bodyMatch = out.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
    const bodyContent = bodyMatch ? bodyMatch[1] : out;
    const visibleText = bodyContent
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
      .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/gi, ' ')
      .replace(/\s+/g, ' ')
      .trim();

    if (visibleText.length < 80) {
      const recoveryPanel = `<div data-tb-empty-fallback="1" style="position:fixed;inset:0;z-index:2147483646;background:#fafafa;color:#111111;display:flex;align-items:center;justify-content:center;padding:24px;font-family:system-ui,-apple-system,sans-serif;box-sizing:border-box;">
  <div style="max-width:440px;width:100%;background:#ffffff;border:1px solid #e5e5e5;border-radius:14px;padding:28px;box-sizing:border-box;">
    <div style="font-size:12px;color:#737373;margin-bottom:8px;">Strict Server Mode</div>
    <h1 style="margin:0 0 10px;font-size:20px;line-height:1.25;font-weight:600;color:#111111;">This page needs JavaScript to display</h1>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.55;color:#525252;">Strict mode removed ${strippedScriptsCount} script${strippedScriptsCount === 1 ? '' : 's'} so no page code ran in your browser, leaving an empty screen. Switch to Interactive mode to load it through the server relay with direct connections blocked.</p>
    <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
      <a href="/i/${sessionId}" style="display:inline-flex;align-items:center;justify-content:center;padding:10px 16px;background:#0b5fff;color:#ffffff;text-decoration:none;border-radius:8px;font-size:14px;font-weight:500;">Switch to Interactive Mode</a>
      <a href="/" style="display:inline-flex;align-items:center;justify-content:center;padding:10px 14px;color:#525252;text-decoration:none;border:1px solid #e5e5e5;border-radius:8px;font-size:14px;font-weight:500;">Back</a>
    </div>
  </div>
</div>`;
      if (/<body\b[^>]*>/i.test(out)) {
        out = out.replace(/<body\b([^>]*)>/i, `<body$1>\n${recoveryPanel}`);
      } else {
        out = `${recoveryPanel}\n${out}`;
      }
    }
  }

  // Inject self-contained Shadow DOM toolbar using CSP nonce in Strict Mode
  if (toolbarMeta) {
    const toolbarScript = buildFloatingToolbarScript({
      ...toolbarMeta,
      rewrittenCount,
      strippedScriptsCount,
    });
    if (/<\/body>/i.test(out)) {
      out = out.replace(/<\/body>/i, `${toolbarScript}\n</body>`);
    } else {
      out = `${out}\n${toolbarScript}`;
    }
  }

  return { html: out, rewrittenCount, strippedScriptsCount };
}

function renderErrorPage(title: string, message: string): string {
  const safeTitle = escapeHtmlAttr(title);
  const safeMsg = escapeHtmlAttr(message);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="referrer" content="no-referrer" />
  <meta http-equiv="x-dns-prefetch-control" content="off" />
  <link rel="icon" href="${NEUTRAL_FAVICON}" />
  <title>TrickyBird</title>
  <style>
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: #f8fafc;
      color: #0f172a;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .box {
      width: 100%;
      max-width: 480px;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 14px;
      padding: 28px;
    }
    h1 { margin: 0 0 10px; font-size: 20px; font-weight: 600; letter-spacing: -0.02em; }
    p { margin: 0 0 18px; font-size: 14px; line-height: 1.6; color: #475569; }
    a {
      display: inline-block;
      background: #0b5fff;
      color: #ffffff;
      text-decoration: none;
      font-size: 13px;
      font-weight: 600;
      padding: 10px 16px;
      border-radius: 8px;
    }
    a:hover { background: #0847c4; }
  </style>
</head>
<body>
  <div class="box">
    <h1>${safeTitle}</h1>
    <p>${safeMsg}</p>
    <a href="/">Return to TrickyBird</a>
  </div>
</body>
</html>`;
}

function checkRateLimit(req: Request, res: Response, next: NextFunction): void {
  const forwarded = req.headers['x-forwarded-for'];
  const key =
    (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : req.socket.remoteAddress) ||
    'anon';
  const now = Date.now();
  const bucket = rateBuckets.get(key);

  if (!bucket || bucket.resetAt < now) {
    rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
    next();
    return;
  }

  bucket.count += 1;
  if (bucket.count > 260) {
    res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' });
    return;
  }
  next();
}

async function handleVaultRequest(req: Request, res: Response, mode: ProxyMode): Promise<void> {
  const prefix = prefixForMode(mode);
  const rawId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const entry = resolveVaultId(rawId || '');

  if (!entry) {
    res
      .status(404)
      .type('html')
      .send(
        renderErrorPage(
          'Session expired',
          'This opaque server session ID is no longer active. Return to TrickyBird to start a fresh session.'
        )
      );
    return;
  }

  const upperMethod = req.method.toUpperCase();
  const isRead = upperMethod === 'GET' || upperMethod === 'HEAD';
  const rangeHeader = typeof req.headers.range === 'string' ? req.headers.range : undefined;
  const nonce = crypto.randomBytes(16).toString('base64');
  const cspHeader = mode === 'strict' ? buildStrictCsp(nonce) : INTERACTIVE_SERVER_ONLY_CSP;

  // Handle rewritten GET forms submitted via POST so query strings never touch browser URL/history
  if (upperMethod === 'POST' && entry.originalMethodHint === 'GET') {
    try {
      const target = new URL(entry.url);
      if (req.body && typeof req.body === 'object') {
        const params = new URLSearchParams();
        for (const [k, v] of Object.entries(req.body)) {
          if (typeof v === 'string') params.append(k, v);
        }
        target.search = params.toString();
      }
      const nextId = registerVaultUrl(target.toString());
      res.redirect(303, `${prefix}/${nextId}`);
      return;
    } catch {
      res
        .status(400)
        .type('html')
        .send(renderErrorPage('Invalid form action', 'The form could not be routed by the server.'));
      return;
    }
  }

  const cacheKey = `${mode}:${rawId}`;
  if (upperMethod === 'GET' && !rangeHeader) {
    const cached = getCachedAsset(cacheKey);
    if (cached) {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('X-DNS-Prefetch-Control', 'off');
      res.setHeader('Content-Security-Policy', cspHeader);
      res.setHeader('X-TrickyBird-Session', rawId);
      res.setHeader('X-TrickyBird-Cache', 'hit');
      res.setHeader('Content-Type', cached.contentType);
      res.setHeader('Cache-Control', 'private, max-age=300');
      res.status(cached.status).send(cached.body);
      return;
    }
  }

  let validatedHostname = 'redacted';
  try {
    const preParsed = await validatePublicUrl(entry.url);
    validatedHostname = preParsed.hostname;

    let bodyString: string | undefined;
    let forwardContentType: string | undefined;

    if (!isRead && req.body !== undefined) {
      const incomingCt = (req.headers['content-type'] || '').toLowerCase();
      if (incomingCt.includes('application/json') && typeof req.body === 'object') {
        bodyString = JSON.stringify(req.body);
        forwardContentType = 'application/json';
      } else if (typeof req.body === 'object' && req.body !== null) {
        const params = new URLSearchParams();
        for (const [k, v] of Object.entries(req.body)) {
          if (typeof v === 'string') params.append(k, v);
        }
        bodyString = params.toString();
        forwardContentType = 'application/x-www-form-urlencoded';
      } else if (typeof req.body === 'string') {
        bodyString = req.body;
        forwardContentType = incomingCt || 'text/plain';
      }
    }

    const fetchResult = await safeProxyFetch(
      preParsed.toString(),
      upperMethod,
      bodyString,
      forwardContentType,
      rangeHeader
    );

    const { response: upstream, finalUrl, strippedHeaders, latencyMs } = fetchResult;
    validatedHostname = finalUrl.hostname;
    const finalId = registerVaultUrl(finalUrl.toString());
    const contentTypeRaw = upstream.headers.get('content-type') || 'application/octet-stream';
    const contentType = contentTypeRaw.toLowerCase();
    const pathnameLow = finalUrl.pathname.toLowerCase();

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('Content-Security-Policy', cspHeader);
    res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), usb=()');
    res.setHeader('X-TrickyBird-Session', finalId);
    res.setHeader('X-TrickyBird-Mode', mode === 'strict' ? 'strict-server' : 'interactive-server');
    res.setHeader('X-TrickyBird-Latency', `${latencyMs}ms`);

    if (upperMethod === 'HEAD') {
      res.setHeader('Content-Type', contentTypeRaw);
      const acceptRanges = upstream.headers.get('accept-ranges');
      const contentLength = upstream.headers.get('content-length');
      if (acceptRanges) res.setHeader('Accept-Ranges', acceptRanges);
      if (contentLength) res.setHeader('Content-Length', contentLength);
      res.status(upstream.status).end();
      return;
    }

    // Stream video/audio/Range responses directly through server without buffering
    const isMediaStream =
      contentType.startsWith('video/') ||
      contentType.startsWith('audio/') ||
      upstream.status === 206 ||
      Boolean(rangeHeader) ||
      /\.(mp4|webm|ogg|mov|m4v|mp3|wav|aac|flac|ts|m4s)$/.test(pathnameLow);

    if (isMediaStream && upstream.body) {
      res.status(upstream.status);
      res.setHeader('Content-Type', contentTypeRaw);
      res.setHeader('Cache-Control', 'private, max-age=300');
      const acceptRanges = upstream.headers.get('accept-ranges');
      const contentRange = upstream.headers.get('content-range');
      const contentLength = upstream.headers.get('content-length');
      if (acceptRanges) res.setHeader('Accept-Ranges', acceptRanges);
      if (contentRange) res.setHeader('Content-Range', contentRange);
      if (contentLength) res.setHeader('Content-Length', contentLength);
      recordAccessLog(req, finalUrl.hostname, upstream.status, contentType.split(';')[0] || 'media', 0);
      const nodeStream = Readable.fromWeb(upstream.body as unknown as NodeWebReadableStream);
      nodeStream.on('error', () => {
        if (!res.headersSent) res.status(502).end();
        else res.end();
      });
      req.on('close', () => {
        nodeStream.destroy();
      });
      nodeStream.pipe(res);
      return;
    }

    const rawBuffer = await readBodyLimited(upstream);

    // Rewrite HLS playlists (.m3u8) to opaque numeric vault IDs
    const isM3u8 =
      contentType.includes('mpegurl') || pathnameLow.endsWith('.m3u8') || pathnameLow.endsWith('.m3u');
    if (isM3u8) {
      const { manifest, count } = rewriteM3u8(rawBuffer.toString('utf8'), finalUrl, prefix);
      recordAccessLog(req, finalUrl.hostname, upstream.status, 'application/vnd.apple.mpegurl', count);
      res.status(upstream.status);
      res.setHeader('Content-Type', 'application/vnd.apple.mpegurl; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.send(manifest);
      return;
    }

    // Rewrite DASH video manifests (.mpd) to opaque numeric vault IDs
    const isMpd = contentType.includes('dash+xml') || pathnameLow.endsWith('.mpd');
    if (isMpd) {
      const { manifest, count } = rewriteMpd(rawBuffer.toString('utf8'), finalUrl, prefix);
      recordAccessLog(req, finalUrl.hostname, upstream.status, 'application/dash+xml', count);
      res.status(upstream.status);
      res.setHeader('Content-Type', 'application/dash+xml; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.send(manifest);
      return;
    }

    if (contentType.includes('text/html') || contentType.includes('application/xhtml+xml')) {
      const rawHtml = rawBuffer.toString('utf8');
      const toolbarMeta: ToolbarMeta = {
        sessionId: finalId,
        mode,
        statusCode: upstream.status,
        latencyMs,
        rewrittenCount: 0,
        strippedScriptsCount: 0,
        strippedHeaders,
        nonce,
      };
      const { html, rewrittenCount } = rewriteHtml(rawHtml, finalUrl, mode, finalId, toolbarMeta);
      recordAccessLog(req, finalUrl.hostname, upstream.status, 'text/html', rewrittenCount);
      res.status(upstream.status);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.send(html);
      return;
    }

    if (contentType.includes('text/css')) {
      const rawCss = rawBuffer.toString('utf8');
      const { css, count } = rewriteCss(rawCss, finalUrl, prefix);
      const cssBuf = Buffer.from(css, 'utf8');
      if (isRead && upstream.status === 200) {
        setCachedAsset(cacheKey, {
          expiresAt: Date.now() + ASSET_CACHE_TTL_MS,
          status: upstream.status,
          contentType: 'text/css; charset=utf-8',
          body: cssBuf,
        });
      }
      recordAccessLog(req, finalUrl.hostname, upstream.status, 'text/css', count);
      res.status(upstream.status);
      res.setHeader('Content-Type', 'text/css; charset=utf-8');
      res.setHeader('Cache-Control', 'private, max-age=300');
      res.send(cssBuf);
      return;
    }

    if (contentType.includes('javascript')) {
      if (mode === 'strict') {
        res.status(204).end();
        return;
      }
      const rawJs = rawBuffer.toString('utf8');
      const { js, count } = rewriteJsImports(rawJs, finalUrl, prefix);
      const jsBuf = Buffer.from(js, 'utf8');
      if (isRead && upstream.status === 200) {
        setCachedAsset(cacheKey, {
          expiresAt: Date.now() + ASSET_CACHE_TTL_MS,
          status: upstream.status,
          contentType: contentTypeRaw,
          body: jsBuf,
        });
      }
      recordAccessLog(req, finalUrl.hostname, upstream.status, 'javascript', count);
      res.status(upstream.status);
      res.setHeader('Content-Type', contentTypeRaw);
      res.setHeader('Cache-Control', 'private, max-age=300');
      res.send(jsBuf);
      return;
    }

    if (isRead && upstream.status === 200 && isCacheableContentType(contentType)) {
      setCachedAsset(cacheKey, {
        expiresAt: Date.now() + ASSET_CACHE_TTL_MS,
        status: upstream.status,
        contentType: contentTypeRaw,
        body: rawBuffer,
      });
    }

    recordAccessLog(req, finalUrl.hostname, upstream.status, contentType, 0);
    res.status(upstream.status);
    res.setHeader('Content-Type', contentTypeRaw);
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.send(rawBuffer);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unable to reach destination server.';
    recordAccessLog(req, validatedHostname, 502, 'error', 0);
    res
      .status(502)
      .type('html')
      .send(renderErrorPage('Could not load this destination', message));
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(express.urlencoded({ extended: false, limit: '256kb' }));
  app.use(express.json({ limit: '128kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Primary launch route: POST /go keeps destination URLs completely out of browser URL bar & history
  app.post('/go', (req, res) => {
    const raw = typeof req.body?.q === 'string' ? req.body.q : '';
    const mode: ProxyMode = req.body?.mode === 'interactive' ? 'interactive' : 'strict';
    try {
      const target = resolveUserLaunchInput(raw);
      const id = registerVaultUrl(target);
      res.redirect(303, `${prefixForMode(mode)}/${id}`);
    } catch {
      const id = registerVaultUrl('https://example.com/');
      res.redirect(303, `${prefixForMode(mode)}/${id}`);
    }
  });

  // Fallback GET /go (e.g. from Interactive JS rewriter) — immediately redirects to opaque numeric /r/<id>
  app.get('/go', (req, res) => {
    const mode: ProxyMode = req.query.m === 'i' ? 'interactive' : 'strict';
    let raw = typeof req.query.q === 'string' ? req.query.q : '';
    if (!raw && typeof req.query.u === 'string') {
      try {
        raw = Buffer.from(req.query.u, 'base64').toString('utf8');
      } catch {
        raw = '';
      }
    }
    try {
      const target = resolveUserLaunchInput(raw);
      const id = registerVaultUrl(target);
      res.redirect(302, `${prefixForMode(mode)}/${id}`);
    } catch {
      const id = registerVaultUrl('https://example.com/');
      res.redirect(302, `${prefixForMode(mode)}/${id}`);
    }
  });

  // Legacy /p/:token route converts straight to opaque vault session ID
  app.all('/p/:token', (req, res) => {
    const rawToken = Array.isArray(req.params.token) ? req.params.token[0] : req.params.token;
    const decoded = decodeLegacyToken(rawToken || '');
    const id = registerVaultUrl(decoded || 'https://example.com/');
    res.redirect(302, `/r/${id}`);
  });

  // Live Proof / Leak Test inspector — POST body avoids putting URL in browser query string
  app.post('/api/inspect', checkRateLimit, async (req, res) => {
    const rawUrlParam =
      typeof req.body?.url === 'string' ? req.body.url.trim() : 'https://example.com/';
    const normalized = /^https?:\/\//i.test(rawUrlParam) ? rawUrlParam : `https://${rawUrlParam}`;

    try {
      const targetUrl = await validatePublicUrl(normalized);
      const sessionId = registerVaultUrl(targetUrl.toString());
      const fetchResult = await safeProxyFetch(targetUrl.toString(), 'GET');
      const {
        response: upstream,
        finalUrl,
        redirectChain,
        outboundHeaders,
        strippedHeaders,
        latencyMs,
      } = fetchResult;
      const finalId = registerVaultUrl(finalUrl.toString());
      const contentType = upstream.headers.get('content-type') || 'unknown';
      const bodyBuffer = await readBodyLimited(upstream);
      let rewrittenCount = 0;
      let strippedScriptsCount = 0;
      let sampleHead = '';

      if (contentType.toLowerCase().includes('text/html')) {
        const rewritten = rewriteHtml(bodyBuffer.toString('utf8'), finalUrl, 'strict', finalId);
        rewrittenCount = rewritten.rewrittenCount;
        strippedScriptsCount = rewritten.strippedScriptsCount;
        sampleHead = rewritten.html.slice(0, 720);
      }

      recordAccessLog(req, finalUrl.hostname, upstream.status, contentType, rewrittenCount);

      res.json({
        ok: true,
        hostname: finalUrl.hostname,
        sessionId: finalId || sessionId,
        proxyPath: `/r/${finalId}`,
        dataTbHostTag: `data-tb-session="${finalId}"`,
        statusCode: upstream.status,
        contentType: contentType.split(';')[0].trim(),
        bytes: bodyBuffer.byteLength,
        latencyMs,
        rewrittenCount,
        strippedScriptsCount,
        redirectChain,
        outboundHeaders: {
          ...outboundHeaders,
          Referer: '(omitted)',
          Origin: '(omitted)',
          Cookie: '(omitted)',
        },
        strippedHeaders,
        enforcedCsp: "default-src 'none'; script-src 'nonce-…'; connect-src 'none'; media-src 'self'",
        serverOnlyMode: true,
        sampleSource: sampleHead,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to inspect address.';
      res.status(400).json({ ok: false, error: message });
    }
  });

  // Ephemeral 48-hour truncated access logs endpoint
  app.get('/api/logs', (_req, res) => {
    pruneLogs();
    res.json({
      retentionHours: 48,
      fieldsStored: [
        'Truncated IP prefix',
        'Destination hostname only',
        'HTTP status',
        'Timestamp',
      ],
      fieldsExcluded: [
        'Full client IP',
        'Page contents',
        'Search queries',
        'Cookies & session tokens',
      ],
      entries: accessLogs.slice(0, 20),
    });
  });

  // Opaque Strict Server Mode (default — zero target JS, connect-src 'none', numeric IDs only)
  app.all('/r/:id', checkRateLimit, (req, res) => {
    void handleVaultRequest(req, res, 'strict');
  });

  // Opaque Interactive Mode (optional opt-in for JS-dependent pages, still server-proxied)
  app.all('/i/:id', checkRateLimit, (req, res) => {
    void handleVaultRequest(req, res, 'interactive');
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`TrickyBird server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
