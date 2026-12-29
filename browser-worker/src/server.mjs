// TwitchDrop browser-worker 内网 HTTP 服务（纯 node:http，零构建、零 Python）。
// 说明：除 /internal/health 外，所有请求与 WebSocket Upgrade 必须携带匹配的内部令牌。

import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { connect } from 'node:net';
import { pathToFileURL } from 'node:url';

import { createPlaywrightDriver, normalizeProxyUrl, SessionError, SessionManager } from './browser.mjs';

const TOKEN_HEADER = 'x-twitchdrop-internal-token';
const DEFAULT_TIMEOUT_SECS = 180;
const MAX_TIMEOUT_SECS = 1800;
const DEFAULT_REFRESH_TIMEOUT_SECS = 45;
const MAX_REFRESH_TIMEOUT_SECS = 300;
const MAX_BODY_BYTES = 64 * 1024;

function sha256Digest(value) {
  return createHash('sha256').update(String(value), 'utf8').digest();
}

export function tokenMatches(expectedSecret, providedToken) {
  if (typeof expectedSecret !== 'string' || expectedSecret === '') {
    return false;
  }
  if (typeof providedToken !== 'string' || providedToken === '') {
    return false;
  }
  const expected = sha256Digest(expectedSecret);
  const provided = sha256Digest(providedToken);
  return expected.length === provided.length && timingSafeEqual(expected, provided);
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('payload_too_large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('invalid_json'));
      }
    });
    req.on('error', () => reject(new Error('request_error')));
  });
}

function parseTimeoutSecs(value, fallback, maxSeconds) {
  if (value === undefined || value === null) {
    return fallback;
  }
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0 || parsed > maxSeconds) {
    return null;
  }
  return parsed;
}

async function handleCreateInteractive(req, res, manager) {
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, 400, { error: error.message === 'payload_too_large' ? 'payload_too_large' : 'invalid_json' });
    return;
  }
  const accountId = typeof body.account_id === 'string' ? body.account_id.trim() : '';
  if (accountId === '') {
    sendJson(res, 400, { error: 'invalid_account_id' });
    return;
  }
  const proxyUrl = normalizeProxyUrl(body.proxy_url);
  if (proxyUrl === null) {
    sendJson(res, 400, { error: 'invalid_proxy_url' });
    return;
  }
  const timeoutSecs = parseTimeoutSecs(body.timeout_secs, DEFAULT_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
  if (timeoutSecs === null) {
    sendJson(res, 400, { error: 'invalid_timeout_secs' });
    return;
  }
  try {
    const snapshot = await manager.createInteractiveSession({
      accountId,
      proxyUrl,
      timeoutSecs,
    });
    sendJson(res, 201, {
      session_id: snapshot.session_id,
      novnc_ws_path: snapshot.novnc_ws_path,
      expires_at: snapshot.expires_at,
    });
  } catch (error) {
    if (error instanceof SessionError) {
      sendJson(res, error.status, { error: error.code });
      return;
    }
    sendJson(res, 500, { error: 'internal_error' });
  }
}

async function handleIntegrityRefresh(req, res, manager) {
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, 400, { error: error.message === 'payload_too_large' ? 'payload_too_large' : 'invalid_json' });
    return;
  }
  const proxyUrl = normalizeProxyUrl(body.proxy_url);
  if (proxyUrl === null) {
    sendJson(res, 400, { error: 'invalid_proxy_url' });
    return;
  }
  const cookiesJson = typeof body.cookies_json === 'string' ? body.cookies_json : '';
  if (cookiesJson.trim() === '') {
    sendJson(res, 400, { error: 'invalid_cookies_json' });
    return;
  }
  const timeoutSecs = parseTimeoutSecs(body.timeout_secs, DEFAULT_REFRESH_TIMEOUT_SECS, MAX_REFRESH_TIMEOUT_SECS);
  if (timeoutSecs === null) {
    sendJson(res, 400, { error: 'invalid_timeout_secs' });
    return;
  }
  try {
    const credentials = await manager.refreshIntegrity({
      proxyUrl,
      cookiesJson,
      timeoutMs: Math.round(timeoutSecs * 1000),
    });
    sendJson(res, 200, {
      client_integrity: credentials.client_integrity ?? null,
      integrity_expires_at: credentials.integrity_expires_at ?? null,
      kp_uidz_ssn: credentials.kp_uidz_ssn ?? null,
      cookies_json: credentials.cookies_json ?? null,
    });
  } catch {
    console.error('[browser-worker] 静默续期失败，返回 502 且不输出任何敏感细节。');
    sendJson(res, 502, { error: 'integrity_refresh_failed' });
  }
}

function proxyNovncHttp(req, res, manager, sessionId, parsedUrl, prefixLength) {
  const session = manager.getSession(sessionId);
  if (!session || !Number.isInteger(session.novncPort)) {
    sendJson(res, 404, { error: 'session_not_found' });
    return;
  }
  const restPath = parsedUrl.pathname.slice(prefixLength) || '/';
  const headers = { ...req.headers };
  delete headers.host;
  delete headers[TOKEN_HEADER];
  const upstream = httpRequest(
    {
      host: '127.0.0.1',
      port: session.novncPort,
      method: req.method,
      path: `${restPath}${parsedUrl.search}`,
      headers,
    },
    (upstreamRes) => {
      res.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers);
      upstreamRes.pipe(res);
    },
  );
  upstream.on('error', () => {
    if (!res.headersSent) {
      sendJson(res, 502, { error: 'novnc_upstream_failed' });
    } else {
      res.end();
    }
  });
  req.pipe(upstream);
}

function rejectUpgrade(socket, statusLine) {
  try {
    socket.write(`HTTP/1.1 ${statusLine}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  } catch {
    // 忽略写入失败
  }
  socket.destroy();
}

function handleUpgrade(req, socket, head, context) {
  const parsedUrl = new URL(req.url || '/', 'http://worker.local');
  if (!tokenMatches(context.internalSecret, req.headers[TOKEN_HEADER])) {
    rejectUpgrade(socket, '401 Unauthorized');
    return;
  }
  const match = parsedUrl.pathname.match(/^\/novnc\/([^/]+)\//);
  if (!match) {
    rejectUpgrade(socket, '404 Not Found');
    return;
  }
  const sessionId = decodeURIComponent(match[1]);
  const session = context.manager.getSession(sessionId);
  if (!session || !Number.isInteger(session.novncPort)) {
    rejectUpgrade(socket, '404 Not Found');
    return;
  }
  const upstream = connect(session.novncPort, '127.0.0.1', () => {
    const headerLines = [`${req.method} ${req.url} HTTP/1.1`];
    for (let index = 0; index < req.rawHeaders.length; index += 2) {
      const name = req.rawHeaders[index];
      const value = req.rawHeaders[index + 1];
      if (String(name).toLowerCase() === TOKEN_HEADER) {
        continue;
      }
      headerLines.push(`${name}: ${value}`);
    }
    upstream.write(`${headerLines.join('\r\n')}\r\n\r\n`);
    if (head && head.length > 0) {
      upstream.write(head);
    }
    upstream.pipe(socket);
    socket.pipe(upstream);
  });
  upstream.on('error', () => {
    try {
      socket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    } catch {
      // 忽略写入失败
    }
    socket.destroy();
  });
  upstream.on('close', () => socket.destroy());
  socket.on('error', () => upstream.destroy());
  socket.on('close', () => upstream.destroy());
}

async function handleRequest(req, res, context) {
  const parsedUrl = new URL(req.url || '/', 'http://worker.local');
  const pathname = parsedUrl.pathname;
  if (req.method === 'GET' && pathname === '/internal/health') {
    sendJson(res, 200, { status: 'ok' });
    return;
  }
  if (!tokenMatches(context.internalSecret, req.headers[TOKEN_HEADER])) {
    sendJson(res, 401, { error: 'unauthorized' });
    return;
  }
  try {
    if (req.method === 'POST' && pathname === '/internal/sessions/interactive') {
      await handleCreateInteractive(req, res, context.manager);
      return;
    }
    if (req.method === 'POST' && pathname === '/internal/integrity/refresh') {
      await handleIntegrityRefresh(req, res, context.manager);
      return;
    }
    const statusMatch = pathname.match(/^\/internal\/sessions\/([^/]+)\/status$/);
    if (req.method === 'GET' && statusMatch) {
      const sessionId = decodeURIComponent(statusMatch[1]);
      const snapshot = context.manager.describe(sessionId);
      if (!snapshot) {
        sendJson(res, 404, { error: 'session_not_found' });
        return;
      }
      sendJson(res, 200, snapshot);
      return;
    }
    const sessionMatch = pathname.match(/^\/internal\/sessions\/([^/]+)$/);
    if (req.method === 'DELETE' && sessionMatch) {
      const sessionId = decodeURIComponent(sessionMatch[1]);
      const deleted = await context.manager.deleteSession(sessionId);
      if (!deleted) {
        sendJson(res, 404, { error: 'session_not_found' });
        return;
      }
      sendJson(res, 200, { ok: true });
      return;
    }
    const novncMatch = pathname.match(/^\/novnc\/([^/]+)(\/.*)?$/);
    if ((req.method === 'GET' || req.method === 'HEAD') && novncMatch) {
      const sessionId = decodeURIComponent(novncMatch[1]);
      const prefixLength = `/novnc/${novncMatch[1]}`.length;
      proxyNovncHttp(req, res, context.manager, sessionId, parsedUrl, prefixLength);
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  } catch {
    console.error('[browser-worker] 处理内部请求时发生未预期错误。');
    if (!res.headersSent) {
      sendJson(res, 500, { error: 'internal_error' });
    } else {
      res.end();
    }
  }
}

export function createWorkerServer({
  internalSecret,
  driver,
  host = '127.0.0.1',
  port = 0,
  maxSessions,
} = {}) {
  if (typeof internalSecret !== 'string' || internalSecret === '') {
    throw new Error('internal_secret_required');
  }
  const manager = new SessionManager({ driver: driver || createPlaywrightDriver(), maxSessions });
  const context = { internalSecret, manager };
  const sockets = new Set();
  const server = createServer((req, res) => {
    handleRequest(req, res, context).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'internal_error' });
      }
    });
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  server.on('upgrade', (req, socket, head) => {
    handleUpgrade(req, socket, head, context);
  });
  return {
    server,
    manager,
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const address = server.address();
          resolve(typeof address === 'object' && address ? address : { address: host, port: 0 });
        });
      });
    },
    async close() {
      manager.disposeAll();
      await new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
        for (const socket of sockets) {
          socket.destroy();
        }
      });
    },
  };
}

async function main() {
  const bind = process.env.TWITCHDROP_WORKER_BIND || '0.0.0.0:9090';
  const secret = process.env.TWITCHDROP_INTERNAL_SECRET || '';
  if (secret === '') {
    console.error('[browser-worker] 缺少 TWITCHDROP_INTERNAL_SECRET，拒绝启动。');
    process.exit(1);
  }
  const separatorIndex = bind.lastIndexOf(':');
  const host = separatorIndex > 0 ? bind.slice(0, separatorIndex) : '0.0.0.0';
  const portText = separatorIndex > 0 ? bind.slice(separatorIndex + 1) : bind;
  const port = Number(portText);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    console.error('[browser-worker] TWITCHDROP_WORKER_BIND 端口非法，拒绝启动。');
    process.exit(1);
  }
  const worker = createWorkerServer({ internalSecret: secret, host, port });
  const shutdown = () => {
    worker.close().finally(() => process.exit(0));
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
  const address = await worker.listen();
  console.log(`[browser-worker] 内网服务已启动：${host}:${address.port}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    console.error('[browser-worker] 启动失败，请检查环境变量与端口占用。');
    process.exit(1);
  });
}
