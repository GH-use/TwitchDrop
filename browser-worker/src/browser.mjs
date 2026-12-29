// TwitchDrop browser-worker：按需浏览器驱动与会话管理器（零构建、零 Python）。
// 说明：生产驱动通过运行时惰性 import('playwright-core') 加载，测试可注入 Mock 驱动。

import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const DEFAULT_SESSION_TIMEOUT_MS = 180000;
export const MAX_SESSION_TIMEOUT_MS = 1800000;
export const MAX_INTERACTIVE_SESSIONS = 2;

const TWITCH_LOGIN_URL = 'https://www.twitch.tv/login';
const TWITCH_HOME_URL = 'https://www.twitch.tv/';
const TWITCH_INTEGRITY_URL = 'https://gql.twitch.tv/integrity';
const TWITCH_CLIENT_ID = 'kimne78kx3ncx6brgo4mv6wki5h1ko';
const CLEANUP_GRACE_MS = 3000;
const NOVNC_WEB_DIR = '/usr/share/novnc';

export const ALLOWED_PROXY_SCHEMES = ['http', 'https', 'socks5', 'socks5h'];

export class SessionError extends Error {
  constructor(code, status) {
    super(code);
    this.name = 'SessionError';
    this.code = code;
    this.status = status;
  }
}

export function validateProxyUrl(value) {
  if (typeof value !== 'string') {
    return false;
  }
  const trimmed = value.trim();
  if (trimmed === '') {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    return ALLOWED_PROXY_SCHEMES.includes(scheme) && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function normalizeProxyUrl(value) {
  if (value === undefined || value === null) {
    return '';
  }
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed === '') {
    return '';
  }
  return validateProxyUrl(trimmed) ? trimmed : null;
}

export function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = createNetServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

function spawnProcess(command, args) {
  const child = spawn(command, args, { stdio: 'ignore' });
  child.on('error', () => {});
  return child;
}

function terminateProcess(child) {
  if (!child || child.exitCode !== null) {
    return Promise.resolve();
  }
  try {
    child.kill('SIGTERM');
  } catch {
    // 忽略终止信号发送失败
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // 忽略强制终止失败
      }
      resolve();
    }, CLEANUP_GRACE_MS);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

function pickDisplayNumber() {
  return 100 + (randomBytes(1)[0] % 800);
}

function startVirtualDisplay(displayNumber, vncPort, novncPort) {
  const display = `:${displayNumber}`;
  const children = [];
  children.push(spawnProcess('Xvfb', [display, '-screen', '0', '1280x800x24', '-nolisten', 'tcp']));
  children.push(
    spawnProcess('x11vnc', [
      '-display',
      display,
      '-rfbport',
      String(vncPort),
      '-forever',
      '-shared',
      '-nopw',
      '-localhost',
    ]),
  );
  children.push(
    spawnProcess('websockify', [
      '--web',
      NOVNC_WEB_DIR,
      String(novncPort),
      `127.0.0.1:${vncPort}`,
    ]),
  );
  return children;
}

function parseProxyForPlaywright(proxyUrl) {
  const parsed = new URL(proxyUrl);
  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  const normalizedScheme = scheme === 'socks5h' ? 'socks5' : scheme;
  const portPart = parsed.port ? `:${parsed.port}` : '';
  const proxy = { server: `${normalizedScheme}://${parsed.hostname}${portPart}` };
  if (parsed.username) {
    proxy.username = decodeURIComponent(parsed.username);
  }
  if (parsed.password) {
    proxy.password = decodeURIComponent(parsed.password);
  }
  return proxy;
}

function parseCookieList(cookiesJson) {
  try {
    const parsed = JSON.parse(cookiesJson);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed
      .filter((cookie) => cookie && typeof cookie.name === 'string' && typeof cookie.value === 'string')
      .map((cookie) => ({
        name: cookie.name,
        value: cookie.value,
        domain: typeof cookie.domain === 'string' ? cookie.domain : '.twitch.tv',
        path: typeof cookie.path === 'string' ? cookie.path : '/',
        expires: typeof cookie.expires === 'number' ? cookie.expires : -1,
        httpOnly: Boolean(cookie.httpOnly),
        secure: cookie.secure === undefined ? true : Boolean(cookie.secure),
        sameSite: cookie.sameSite || 'Lax',
      }));
  } catch {
    return [];
  }
}

async function fetchIntegrityToken(page) {
  try {
    const result = await page.evaluate(
      async ({ url, clientId }) => {
        try {
          const response = await fetch(url, {
            method: 'POST',
            headers: { 'Client-ID': clientId },
            credentials: 'include',
          });
          if (!response.ok) {
            return null;
          }
          return await response.json();
        } catch {
          return null;
        }
      },
      { url: TWITCH_INTEGRITY_URL, clientId: TWITCH_CLIENT_ID },
    );
    return result;
  } catch {
    return null;
  }
}

async function extractCredentials(page, context) {
  const cookies = await context.cookies();
  const authCookie = cookies.find((cookie) => cookie.name === 'auth-token');
  if (!authCookie || !authCookie.value) {
    return null;
  }
  const kpUidz = cookies.find((cookie) => cookie.name === 'kp_uidz_ssn');
  const integrity = await fetchIntegrityToken(page);
  let login = null;
  let twitchUserId = null;
  try {
    const profile = await page.evaluate(async () => {
      try {
        const response = await fetch('https://www.twitch.tv/', { credentials: 'include' });
        const html = await response.text();
        const loginMatch = html.match(/"login":"([^"]+)"/);
        const idMatch = html.match(/"userID":"(\d+)"/);
        return {
          login: loginMatch ? loginMatch[1] : null,
          userId: idMatch ? idMatch[1] : null,
        };
      } catch {
        return { login: null, userId: null };
      }
    });
    login = profile.login;
    twitchUserId = profile.userId;
  } catch {
    login = null;
    twitchUserId = null;
  }
  const integrityToken = integrity && typeof integrity.token === 'string' ? integrity.token : null;
  const integrityExpires = integrity && integrity.expiration
    ? Math.floor(new Date(integrity.expiration).getTime() / 1000)
    : null;
  const safeCookies = cookies.map((cookie) => ({
    name: cookie.name,
    value: cookie.value,
    domain: cookie.domain,
    path: cookie.path,
    expires: cookie.expires,
    httpOnly: cookie.httpOnly,
    secure: cookie.secure,
    sameSite: cookie.sameSite,
  }));
  return {
    auth_token: authCookie.value,
    client_integrity: integrityToken,
    integrity_expires_at: integrityExpires,
    kp_uidz_ssn: kpUidz ? kpUidz.value : null,
    cookies_json: JSON.stringify(safeCookies),
    twitch_user_id: twitchUserId,
    login,
  };
}

export function createPlaywrightDriver() {
  return {
    async startInteractive({ sessionId, proxyUrl, timeoutMs, onCompleted, onError }) {
      const workDir = await mkdtemp(join(tmpdir(), 'twitchdrop-login-'));
      const displayNumber = pickDisplayNumber();
      const vncPort = await getFreePort();
      const novncPort = await getFreePort();
      const children = startVirtualDisplay(displayNumber, vncPort, novncPort);
      let browser = null;
      let closed = false;

      const dispose = async () => {
        if (closed) {
          return;
        }
        closed = true;
        try {
          if (browser) {
            await browser.close();
          }
        } catch {
          // 忽略浏览器关闭异常
        }
        for (const child of children) {
          await terminateProcess(child);
        }
        await rm(workDir, { recursive: true, force: true });
      };

      const run = async () => {
        const { firefox } = await import('playwright-core');
        const proxy = proxyUrl ? parseProxyForPlaywright(proxyUrl) : undefined;
        browser = await firefox.launch({
          headless: false,
          env: {
            ...process.env,
            DISPLAY: `:${displayNumber}`,
            MOZ_DISABLE_CONTENT_SANDBOX: '1',
          },
        });
        const context = await browser.newContext(proxy ? { proxy } : {});
        const page = await context.newPage();
        await page.goto(TWITCH_LOGIN_URL, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline && !closed) {
          const credentials = await extractCredentials(page, context);
          if (credentials) {
            onCompleted(credentials);
            return;
          }
          await new Promise((resolve) => setTimeout(resolve, 2000));
        }
        if (!closed) {
          onError(new Error('login_timeout'));
        }
      };

      run()
        .catch((error) => {
          if (!closed) {
            onError(error);
          }
        });

      return { sessionId, novncPort, close: dispose };
    },

    async refreshIntegrity({ proxyUrl, cookiesJson, timeoutMs }) {
      const { firefox } = await import('playwright-core');
      const workDir = await mkdtemp(join(tmpdir(), 'twitchdrop-integrity-'));
      let browser = null;
      try {
        const proxy = proxyUrl ? parseProxyForPlaywright(proxyUrl) : undefined;
        browser = await firefox.launch({
          headless: true,
          env: {
            ...process.env,
            MOZ_DISABLE_CONTENT_SANDBOX: '1',
          },
        });
        const context = await browser.newContext(proxy ? { proxy } : {});
        const cookies = parseCookieList(cookiesJson);
        if (cookies.length > 0) {
          await context.addCookies(cookies);
        }
        const page = await context.newPage();
        await page.goto(TWITCH_HOME_URL, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
        const deadline = Date.now() + timeoutMs;
        let credentials = null;
        while (Date.now() < deadline) {
          credentials = await extractCredentials(page, context);
          if (credentials && credentials.client_integrity) {
            break;
          }
          await new Promise((resolve) => setTimeout(resolve, 1000));
        }
        if (!credentials) {
          throw new Error('integrity_refresh_failed');
        }
        return credentials;
      } finally {
        try {
          if (browser) {
            await browser.close();
          }
        } catch {
          // 忽略浏览器关闭异常
        }
        await rm(workDir, { recursive: true, force: true });
      }
    },
  };
}

export class SessionManager {
  constructor({ driver, maxSessions = MAX_INTERACTIVE_SESSIONS, now = () => Date.now(), sessionIdFactory } = {}) {
    if (!driver) {
      throw new Error('driver_required');
    }
    this.driver = driver;
    this.maxSessions = maxSessions;
    this.now = now;
    this.sessionIdFactory = sessionIdFactory || (() => randomBytes(16).toString('base64url'));
    this.sessions = new Map();
    this.disposed = false;
  }

  activeCount() {
    let count = 0;
    for (const session of this.sessions.values()) {
      if (session.status === 'pending') {
        count += 1;
      }
    }
    return count;
  }

  getSession(sessionId) {
    return this.sessions.get(sessionId) || null;
  }

  async createInteractiveSession({ accountId, proxyUrl, timeoutSecs }) {
    if (this.disposed) {
      throw new SessionError('worker_disposed', 503);
    }
    if (this.activeCount() >= this.maxSessions) {
      throw new SessionError('too_many_sessions', 429);
    }
    const timeoutMs = Math.max(1, Math.round(timeoutSecs * 1000));
    const sessionId = this.sessionIdFactory();
    const createdAt = this.now();
    const expiresAt = Math.floor((createdAt + timeoutMs) / 1000);
    const record = {
      id: sessionId,
      accountId,
      proxyUrl,
      status: 'pending',
      createdAt,
      expiresAt,
      novncPort: null,
      credentials: null,
      handle: null,
      timer: null,
    };
    this.sessions.set(sessionId, record);
    record.timer = setTimeout(() => {
      this.expireSession(sessionId);
    }, timeoutMs);
    if (typeof record.timer.unref === 'function') {
      record.timer.unref();
    }
    try {
      const handle = await this.driver.startInteractive({
        sessionId,
        proxyUrl,
        timeoutMs,
        onCompleted: (credentials) => this.completeSession(sessionId, credentials),
        onError: () => this.failSession(sessionId),
      });
      record.handle = handle || null;
      record.novncPort = handle && Number.isInteger(handle.novncPort) ? handle.novncPort : null;
      if (record.status !== 'pending') {
        await this.disposeHandle(record);
      }
    } catch {
      this.failSession(sessionId);
      await this.disposeHandle(record);
    }
    return this.describe(sessionId);
  }

  completeSession(sessionId, credentials) {
    const record = this.sessions.get(sessionId);
    if (!record || record.status !== 'pending') {
      return;
    }
    record.status = 'completed';
    record.credentials = credentials || {};
    if (record.timer) {
      clearTimeout(record.timer);
      record.timer = null;
    }
  }

  failSession(sessionId) {
    const record = this.sessions.get(sessionId);
    if (!record || record.status !== 'pending') {
      return;
    }
    record.status = 'error';
    if (record.timer) {
      clearTimeout(record.timer);
      record.timer = null;
    }
    console.error('[browser-worker] 浏览器驱动执行失败，会话已标记为 error。');
  }

  expireSession(sessionId) {
    const record = this.sessions.get(sessionId);
    if (!record || record.status !== 'pending') {
      return;
    }
    record.status = 'expired';
    if (record.timer) {
      clearTimeout(record.timer);
      record.timer = null;
    }
    this.disposeHandle(record).catch(() => {});
  }

  async disposeHandle(record) {
    const handle = record.handle;
    record.handle = null;
    if (handle && typeof handle.close === 'function') {
      try {
        await handle.close();
      } catch {
        // 忽略回收异常
      }
    }
  }

  async deleteSession(sessionId) {
    const record = this.sessions.get(sessionId);
    if (!record) {
      return false;
    }
    if (record.timer) {
      clearTimeout(record.timer);
      record.timer = null;
    }
    await this.disposeHandle(record);
    this.sessions.delete(sessionId);
    return true;
  }

  async refreshIntegrity({ proxyUrl, cookiesJson, timeoutMs }) {
    return this.driver.refreshIntegrity({ proxyUrl, cookiesJson, timeoutMs });
  }

  describe(sessionId) {
    const record = this.sessions.get(sessionId);
    if (!record) {
      return null;
    }
    const credentials = record.credentials || {};
    return {
      session_id: record.id,
      status: record.status,
      expires_at: record.expiresAt,
      novnc_ws_path: `/novnc/${record.id}/websockify`,
      novnc_port: record.novncPort,
      auth_token: credentials.auth_token ?? null,
      client_integrity: credentials.client_integrity ?? null,
      integrity_expires_at: credentials.integrity_expires_at ?? null,
      kp_uidz_ssn: credentials.kp_uidz_ssn ?? null,
      cookies_json: credentials.cookies_json ?? null,
      twitch_user_id: credentials.twitch_user_id ?? null,
      login: credentials.login ?? null,
    };
  }

  disposeAll() {
    this.disposed = true;
    for (const record of this.sessions.values()) {
      if (record.timer) {
        clearTimeout(record.timer);
        record.timer = null;
      }
      this.disposeHandle(record).catch(() => {});
    }
    this.sessions.clear();
  }
}
