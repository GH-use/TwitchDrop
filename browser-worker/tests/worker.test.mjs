// TwitchDrop browser-worker 行为测试（Mock 驱动 + 127.0.0.1:0 动态端口，零外网依赖）。

import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import { connect as netConnect } from 'node:net';

import { createWorkerServer } from '../src/server.mjs';

const SECRET = 'worker-internal-secret-001';
const TOKEN_HEADER = 'x-twitchdrop-internal-token';

function authHeaders() {
  return { [TOKEN_HEADER]: SECRET };
}

function httpRequest(address, method, path, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body === null
      ? null
      : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const finalHeaders = { ...headers };
    if (payload) {
      finalHeaders['content-type'] = 'application/json';
      finalHeaders['content-length'] = payload.length;
    }
    const req = request(
      {
        host: address.address,
        port: address.port,
        method,
        path,
        headers: finalHeaders,
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      },
    );
    req.on('error', reject);
    req.setTimeout(5000, () => {
      req.destroy(new Error(`HTTP 请求超时：${method} ${path}`));
    });
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

function createMockDriver(novncPort) {
  const state = {
    started: [],
    closed: [],
    refreshes: [],
    pending: new Map(),
    refreshError: null,
  };
  const driver = {
    async startInteractive({ sessionId, proxyUrl, timeoutMs, onCompleted, onError }) {
      state.started.push({ sessionId, proxyUrl, timeoutMs });
      state.pending.set(sessionId, { onCompleted, onError });
      return {
        novncPort,
        close: async () => {
          state.closed.push(sessionId);
        },
      };
    },
    async refreshIntegrity({ proxyUrl, cookiesJson, timeoutMs }) {
      state.refreshes.push({ proxyUrl, cookiesJson, timeoutMs });
      if (state.refreshError) {
        throw state.refreshError;
      }
      return {
        client_integrity: 'fresh-client-integrity',
        integrity_expires_at: 1893456000,
        kp_uidz_ssn: 'fresh-ssn',
        cookies_json: cookiesJson,
      };
    },
  };
  return { driver, state };
}

function completeSession(state, sessionId, credentials) {
  const pending = state.pending.get(sessionId);
  assert.ok(pending, '该会话应处于等待完成状态');
  pending.onCompleted(credentials);
}

function createMockNovncUpstream() {
  const sockets = new Set();
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('novnc-http-ok');
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  server.on('upgrade', (req, socket) => {
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
    socket.on('data', (chunk) => {
      socket.write(Buffer.concat([Buffer.from('echo:'), chunk]));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolve({
        server,
        port: address.port,
        closeAll: () =>
          new Promise((resolveClose) => {
            for (const socket of sockets) {
              socket.destroy();
            }
            server.close(() => resolveClose());
          }),
      });
    });
  });
}

test('health 免鉴权且受保护路由强制校验内部令牌', { timeout: 10000 }, async () => {
  const { driver } = createMockDriver(1);
  const worker = createWorkerServer({ internalSecret: SECRET, driver, host: '127.0.0.1', port: 0 });
  const address = await worker.listen();
  try {
    const health = await httpRequest(address, 'GET', '/internal/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'ok');

    const missing = await httpRequest(address, 'POST', '/internal/sessions/interactive', {}, {});
    assert.equal(missing.status, 401);
    const wrong = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      { [TOKEN_HEADER]: 'wrong-secret-value' },
      {},
    );
    assert.equal(wrong.status, 401);
    const authorized = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      {},
    );
    assert.equal(authorized.status, 400);
    const unknown = await httpRequest(address, 'GET', '/internal/unknown', authHeaders());
    assert.equal(unknown.status, 404);
  } finally {
    await worker.close();
  }
});

test('交互会话经历 pending 到 completed 并支持 DELETE 回收', { timeout: 10000 }, async () => {
  const { driver, state } = createMockDriver(1);
  const worker = createWorkerServer({ internalSecret: SECRET, driver, host: '127.0.0.1', port: 0 });
  const address = await worker.listen();
  try {
    const created = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      {
        account_id: 'acc-1',
        proxy_url: 'socks5://user:SecretProxyPw@proxy.example.test:1080',
        timeout_secs: 60,
      },
    );
    assert.equal(created.status, 201);
    const sessionId = created.json.session_id;
    assert.ok(typeof sessionId === 'string' && sessionId.length > 0);
    assert.equal(created.json.novnc_ws_path, `/novnc/${sessionId}/websockify`);
    assert.ok(Number.isInteger(created.json.expires_at));

    const pending = await httpRequest(
      address,
      'GET',
      `/internal/sessions/${sessionId}/status`,
      authHeaders(),
    );
    assert.equal(pending.status, 200);
    assert.equal(pending.json.status, 'pending');

    completeSession(state, sessionId, {
      auth_token: 'auth-token-value',
      client_integrity: 'integrity-value',
      integrity_expires_at: 1893456000,
      kp_uidz_ssn: 'ssn-1',
      cookies_json: '[{"name":"auth-token","value":"auth-token-value"}]',
      twitch_user_id: '12345',
      login: 'tester',
    });

    const completed = await httpRequest(
      address,
      'GET',
      `/internal/sessions/${sessionId}/status`,
      authHeaders(),
    );
    assert.equal(completed.status, 200);
    assert.equal(completed.json.status, 'completed');
    assert.equal(completed.json.auth_token, 'auth-token-value');
    assert.equal(completed.json.client_integrity, 'integrity-value');
    assert.equal(completed.json.kp_uidz_ssn, 'ssn-1');
    assert.equal(completed.json.twitch_user_id, '12345');
    assert.equal(completed.json.login, 'tester');
    assert.equal(completed.json.integrity_expires_at, 1893456000);

    const deleted = await httpRequest(
      address,
      'DELETE',
      `/internal/sessions/${sessionId}`,
      authHeaders(),
    );
    assert.equal(deleted.status, 200);
    assert.ok(state.closed.includes(sessionId));
    const gone = await httpRequest(
      address,
      'GET',
      `/internal/sessions/${sessionId}/status`,
      authHeaders(),
    );
    assert.equal(gone.status, 404);
    const deleteAgain = await httpRequest(
      address,
      'DELETE',
      `/internal/sessions/${sessionId}`,
      authHeaders(),
    );
    assert.equal(deleteAgain.status, 404);
  } finally {
    await worker.close();
  }
});

test('proxy_url 省略、null 或空串允许无代理直连且非法协议仍被拒绝', { timeout: 10000 }, async () => {
  const { driver, state } = createMockDriver(1);
  const worker = createWorkerServer({
    internalSecret: SECRET,
    driver,
    host: '127.0.0.1',
    port: 0,
    maxSessions: 5,
  });
  const address = await worker.listen();
  try {
    for (const payload of [
      { account_id: 'direct-1', timeout_secs: 60 },
      { account_id: 'direct-2', proxy_url: null, timeout_secs: 60 },
      { account_id: 'direct-3', proxy_url: '', timeout_secs: 60 },
    ]) {
      const created = await httpRequest(
        address,
        'POST',
        '/internal/sessions/interactive',
        authHeaders(),
        payload,
      );
      assert.equal(created.status, 201);
    }
    assert.ok(state.started.length === 3);
    assert.ok(state.started.every((item) => item.proxyUrl === ''));

    const invalid = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      { account_id: 'direct-4', proxy_url: 'ftp://proxy.example.test:21', timeout_secs: 60 },
    );
    assert.equal(invalid.status, 400);
    assert.equal(invalid.json.error, 'invalid_proxy_url');
  } finally {
    await worker.close();
  }
});

test('交互会话并发上限拒绝且超时会自动过期回收', { timeout: 10000 }, async () => {
  const { driver, state } = createMockDriver(1);
  const worker = createWorkerServer({
    internalSecret: SECRET,
    driver,
    host: '127.0.0.1',
    port: 0,
    maxSessions: 2,
  });
  const address = await worker.listen();
  try {
    const first = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      { account_id: 'acc-1', proxy_url: 'http://proxy.example.test:8080', timeout_secs: 60 },
    );
    assert.equal(first.status, 201);
    const second = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      { account_id: 'acc-2', proxy_url: 'http://proxy.example.test:8080', timeout_secs: 0.05 },
    );
    assert.equal(second.status, 201);
    const third = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      { account_id: 'acc-3', proxy_url: 'http://proxy.example.test:8080', timeout_secs: 60 },
    );
    assert.equal(third.status, 429);
    assert.equal(third.json.error, 'too_many_sessions');

    await new Promise((resolve) => setTimeout(resolve, 150));
    const expiredId = second.json.session_id;
    const expired = await httpRequest(
      address,
      'GET',
      `/internal/sessions/${expiredId}/status`,
      authHeaders(),
    );
    assert.equal(expired.status, 200);
    assert.equal(expired.json.status, 'expired');
    assert.ok(state.closed.includes(expiredId));

    const fourth = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      { account_id: 'acc-4', proxy_url: 'http://proxy.example.test:8080', timeout_secs: 60 },
    );
    assert.equal(fourth.status, 201);
  } finally {
    await worker.close();
  }
});

test('integrity 续期校验协议且驱动异常返回 502 不泄露敏感信息', { timeout: 10000 }, async () => {
  const { driver, state } = createMockDriver(1);
  const worker = createWorkerServer({ internalSecret: SECRET, driver, host: '127.0.0.1', port: 0 });
  const address = await worker.listen();
  try {
    const refreshed = await httpRequest(
      address,
      'POST',
      '/internal/integrity/refresh',
      authHeaders(),
      {
        proxy_url: 'socks5h://proxy.example.test:1080',
        cookies_json: '[]',
        timeout_secs: 30,
      },
    );
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.json.client_integrity, 'fresh-client-integrity');
    assert.equal(refreshed.json.kp_uidz_ssn, 'fresh-ssn');
    assert.equal(state.refreshes.length, 1);

    const invalid = await httpRequest(
      address,
      'POST',
      '/internal/integrity/refresh',
      authHeaders(),
      { proxy_url: 'ftp://proxy.example.test:21', cookies_json: '[]' },
    );
    assert.equal(invalid.status, 400);
    assert.equal(invalid.json.error, 'invalid_proxy_url');

    state.refreshError = new Error('driver failed with token=SuperSecretCookieValue');
    const failed = await httpRequest(
      address,
      'POST',
      '/internal/integrity/refresh',
      authHeaders(),
      { proxy_url: 'socks5h://proxy.example.test:1080', cookies_json: '[]' },
    );
    assert.equal(failed.status, 502);
    assert.equal(failed.json.error, 'integrity_refresh_failed');
    assert.ok(!failed.text.includes('SuperSecretCookieValue'));
    assert.ok(!failed.text.includes('socks5h://'));
  } finally {
    await worker.close();
  }
});

test('novnc 路径透传 HTTP 与 WebSocket Upgrade 鉴权与转发', { timeout: 10000 }, async () => {
  const upstream = await createMockNovncUpstream();
  const { driver } = createMockDriver(upstream.port);
  const worker = createWorkerServer({ internalSecret: SECRET, driver, host: '127.0.0.1', port: 0 });
  const address = await worker.listen();
  try {
    const created = await httpRequest(
      address,
      'POST',
      '/internal/sessions/interactive',
      authHeaders(),
      { account_id: 'acc-1', proxy_url: 'http://proxy.example.test:8080', timeout_secs: 60 },
    );
    assert.equal(created.status, 201);
    const sessionId = created.json.session_id;

    const httpOk = await httpRequest(
      address,
      'GET',
      `/novnc/${sessionId}/vnc.html?autoconnect=true`,
      authHeaders(),
    );
    assert.equal(httpOk.status, 200);
    assert.equal(httpOk.text, 'novnc-http-ok');

    const unauthorized = await httpRequest(address, 'GET', `/novnc/${sessionId}/vnc.html`);
    assert.equal(unauthorized.status, 401);

    const echoed = await new Promise((resolve, reject) => {
      const socket = netConnect(address.port, address.address, () => {
        const lines = [
          `GET /novnc/${sessionId}/websockify HTTP/1.1`,
          `Host: ${address.address}:${address.port}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
          'Sec-WebSocket-Version: 13',
          `${TOKEN_HEADER}: ${SECRET}`,
          '',
          '',
        ];
        socket.write(lines.join('\r\n'));
      });
      let buffer = '';
      let upgraded = false;
      let timer = null;
      const finish = (error, value) => {
        if (timer) {
          clearTimeout(timer);
        }
        socket.destroy();
        if (error) {
          reject(error);
        } else {
          resolve(value);
        }
      };
      timer = setTimeout(
        () => finish(new Error(`websocket 透传超时，已收到：${buffer.slice(0, 200)}`)),
        3000,
      );
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        if (!upgraded && buffer.includes('101 Switching Protocols')) {
          upgraded = true;
          socket.write('hello-ws');
          return;
        }
        if (upgraded && buffer.includes('echo:hello-ws')) {
          finish(null, 'echo:hello-ws');
        }
      });
      socket.on('error', (error) => finish(error));
    });
    assert.equal(echoed, 'echo:hello-ws');
  } finally {
    await worker.close();
    await upstream.closeAll();
  }
});
