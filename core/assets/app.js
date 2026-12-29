'use strict';

const metaContent = (name) => {
  const node = document.querySelector(`meta[name="${name}"]`);
  return node ? node.getAttribute('content') || '' : '';
};

const BASE_PATH = metaContent('td-base-path');
const EMBED_ACCOUNT_ID = Number(metaContent('td-account-id')) || null;

const appState = {
  accounts: [],
  statuses: new Map(),
  editingAccount: null,
  loginAccountId: null,
  browserSessionId: null,
  browserPollTimer: null,
  eventSource: null,
};

function apiUrl(path) {
  return `${BASE_PATH}${path}`;
}

function $(id) {
  return document.getElementById(id);
}

function createEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearNode(node) {
  if (node) node.replaceChildren();
}

function formatTime(epochSeconds) {
  if (!epochSeconds) return '-';
  const date = new Date(Number(epochSeconds) * 1000);
  if (Number.isNaN(date.getTime())) return '-';
  return date.toLocaleString();
}

function showToast(message, isError = false) {
  const toast = $('toast');
  if (!toast) return;
  toast.textContent = message;
  toast.classList.toggle('toast-error', Boolean(isError));
  toast.classList.remove('hidden');
  if (toast._timer) clearTimeout(toast._timer);
  toast._timer = setTimeout(() => toast.classList.add('hidden'), 3200);
}

async function apiRequest(path, options = {}) {
  const opts = { credentials: 'same-origin', ...options };
  if (opts.body && typeof opts.body !== 'string') {
    opts.headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    opts.body = JSON.stringify(opts.body);
  }
  const response = await fetch(apiUrl(path), opts);
  const contentType = response.headers.get('content-type') || '';
  let payload = null;
  if (contentType.includes('application/json')) {
    payload = await response.json().catch(() => null);
  } else {
    payload = await response.text();
  }
  if (!response.ok) {
    const message = payload && typeof payload === 'object' && payload.error
      ? payload.error
      : `请求失败（HTTP ${response.status}）`;
    const error = new Error(message);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

function showLoginView() {
  $('app-view').classList.add('hidden');
  $('login-view').classList.remove('hidden');
  const passwordInput = $('login-password');
  if (passwordInput) passwordInput.focus();
}

function showAppView() {
  $('login-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
}

function setLoginError(message) {
  const box = $('login-error');
  if (!box) return;
  if (message) {
    box.textContent = message;
    box.classList.remove('hidden');
  } else {
    box.textContent = '';
    box.classList.add('hidden');
  }
}

async function handleLogin(event) {
  event.preventDefault();
  setLoginError('');
  const password = $('login-password').value;
  const operatorLabel = $('login-operator').value.trim();
  try {
    const result = await apiRequest('/api/v1/auth/login', {
      method: 'POST',
      body: { password, operator_label: operatorLabel || null },
    });
    $('login-password').value = '';
    const operatorNode = $('operator-label');
    if (operatorNode) operatorNode.textContent = `操作者：${result.operator_label || 'admin'}`;
    await enterApp();
  } catch (error) {
    setLoginError(error.message);
  }
}

async function handleLogout() {
  try {
    await apiRequest('/api/v1/auth/logout', { method: 'POST' });
  } catch (error) {
    // 即使会话已失效也返回登录页
  }
  closeEventSource();
  showLoginView();
  showToast('已登出');
}

async function enterApp() {
  showAppView();
  if (EMBED_ACCOUNT_ID) {
    await loadSingleAccount();
    connectAccountStream(EMBED_ACCOUNT_ID);
    return;
  }
  await refreshAll();
}

async function refreshAll() {
  if (EMBED_ACCOUNT_ID) {
    await loadSingleAccount();
    return;
  }
  try {
    const [accountsPayload, claimsPayload, auditsPayload, sessionsPayload] = await Promise.all([
      apiRequest('/api/v1/accounts'),
      apiRequest('/api/v1/drops/claims?limit=50'),
      apiRequest('/api/v1/audit-logs?limit=50'),
      apiRequest('/api/v1/auth/sessions'),
    ]);
    appState.accounts = accountsPayload.accounts || [];
    const statusPairs = await Promise.all(appState.accounts.map(async (account) => {
      try {
        const status = await apiRequest(`/accounts/${account.id}/status`);
        return [account.id, status];
      } catch (error) {
        return [account.id, null];
      }
    }));
    appState.statuses = new Map(statusPairs);
    renderAccounts();
    renderClaimsTable($('claims-body'), claimsPayload.items || []);
    renderAudits(auditsPayload.items || []);
    renderSessions(sessionsPayload.sessions || []);
  } catch (error) {
    if (error.status === 401) {
      showLoginView();
      return;
    }
    showToast(error.message, true);
  }
}

function actionButton(label, handler, className = '') {
  const button = createEl('button', `btn-small ${className}`.trim(), label);
  button.type = 'button';
  button.addEventListener('click', handler);
  return button;
}

function statusBadge(text, kind) {
  return createEl('span', `badge badge-${kind}`, text);
}

function renderAccounts() {
  const tbody = $('accounts-body');
  if (!tbody) return;
  clearNode(tbody);
  if (appState.accounts.length === 0) {
    const row = createEl('tr');
    const cell = createEl('td', 'muted', '暂无账号，请点击“新增账号”。');
    cell.colSpan = 9;
    row.appendChild(cell);
    tbody.appendChild(row);
    return;
  }
  for (const account of appState.accounts) {
    const statusPayload = appState.statuses.get(account.id);
    const runtime = statusPayload ? statusPayload.runtime : null;
    const row = createEl('tr');

    row.appendChild(createEl('td', '', account.id));
    row.appendChild(createEl('td', '', account.login));
    row.appendChild(createEl('td', '', account.enabled ? '是' : '否'));
    row.appendChild(createEl('td', '', account.proxy_masked || '直连'));

    const credCell = createEl('td');
    const credWrap = createEl('div', 'cell-actions');
    credWrap.appendChild(statusBadge(account.has_auth_token ? 'auth 已配置' : 'auth 缺失', account.has_auth_token ? 'ok' : 'missing'));
    credWrap.appendChild(statusBadge(account.has_integrity_token ? 'integrity 已配置' : 'integrity 缺失', account.has_integrity_token ? 'ok' : 'missing'));
    credCell.appendChild(credWrap);
    row.appendChild(credCell);

    const stateCell = createEl('td');
    if (runtime) {
      stateCell.appendChild(statusBadge(runtime.state || 'idle', runtime.state === 'running' ? 'ok' : 'warn'));
      if (runtime.last_error) {
        const errLine = createEl('div', 'error-text', runtime.last_error);
        stateCell.appendChild(errLine);
      }
    } else {
      stateCell.appendChild(createEl('span', 'muted', '未知'));
    }
    row.appendChild(stateCell);

    const gameCell = createEl('td', 'wrap-cell', `${runtime && runtime.active_game ? runtime.active_game : '-'} / ${runtime && runtime.active_channel ? runtime.active_channel : '-'}`);
    row.appendChild(gameCell);

    row.appendChild(createEl('td', '', runtime ? runtime.heartbeat_count : 0));

    const actionsCell = createEl('td');
    const actions = createEl('div', 'cell-actions');
    const detailLink = createEl('a', 'button-link btn-small', '详情');
    detailLink.href = apiUrl(`/accounts/${account.id}`);
    actions.appendChild(detailLink);
    actions.appendChild(actionButton('启动', () => runAccountAction(account.id, 'start')));
    actions.appendChild(actionButton('停止', () => runAccountAction(account.id, 'stop')));
    actions.appendChild(actionButton('刷新', () => runAccountAction(account.id, 'refresh')));
    actions.appendChild(actionButton('编辑', () => openAccountModal(account)));
    actions.appendChild(actionButton('登录', () => openLoginModal(account.id)));
    actions.appendChild(actionButton('删除', () => deleteAccount(account), 'danger'));
    actionsCell.appendChild(actions);
    row.appendChild(actionsCell);

    tbody.appendChild(row);
  }
}

async function runAccountAction(accountId, action) {
  try {
    await apiRequest(`/accounts/${accountId}/actions/${action}`, { method: 'POST' });
    showToast(`已提交操作：${action}`);
    if (EMBED_ACCOUNT_ID) {
      await loadSingleAccount();
    } else {
      await refreshAll();
    }
  } catch (error) {
    showToast(error.message, true);
  }
}

function hideAccountFormError() {
  const box = $('account-form-error-box');
  const text = $('account-form-error-text');
  const refreshButton = $('btn-conflict-refresh');
  if (box) box.classList.add('hidden');
  if (text) text.textContent = '';
  if (refreshButton) refreshButton.classList.add('hidden');
}

function showAccountFormError(message, showRefresh = false) {
  const box = $('account-form-error-box');
  const text = $('account-form-error-text');
  const refreshButton = $('btn-conflict-refresh');
  if (text) text.textContent = message;
  if (box) box.classList.remove('hidden');
  if (refreshButton) refreshButton.classList.toggle('hidden', !showRefresh);
}

function openAccountModal(account) {
  appState.editingAccount = account || null;
  $('account-modal-title').textContent = account ? `编辑账号 #${account.id}` : '新增账号';
  $('account-login').value = account ? account.login : '';
  $('account-display-name').value = account && account.display_name ? account.display_name : '';
  $('account-twitch-id').value = account && account.twitch_user_id ? account.twitch_user_id : '';
  $('account-enabled').checked = account ? Boolean(account.enabled) : true;
  $('account-priority-games').value = account && Array.isArray(account.priority_games) ? account.priority_games.join(', ') : '';
  $('account-proxy-input').value = '';
  $('account-proxy-mode').value = account ? 'keep' : 'set';
  $('account-proxy-hint').textContent = account
    ? `当前代理：${account.proxy_masked || '未配置（直连）'}`
    : '代理可留空表示直连';
  hideAccountFormError();
  $('account-modal').classList.remove('hidden');
}

function closeAccountModal() {
  $('account-modal').classList.add('hidden');
  appState.editingAccount = null;
}

async function submitAccountForm(event) {
  event.preventDefault();
  hideAccountFormError();
  const editing = appState.editingAccount;
  const login = $('account-login').value.trim();
  if (!login) {
    showAccountFormError('login 不能为空');
    return;
  }
  const priorityRaw = $('account-priority-games').value;
  const priorityGames = priorityRaw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  const payload = {
    login,
    display_name: $('account-display-name').value.trim() || null,
    twitch_user_id: $('account-twitch-id').value.trim() || null,
    enabled: $('account-enabled').checked,
    priority_games: priorityGames,
  };
  const proxyMode = $('account-proxy-mode').value;
  const proxyValue = $('account-proxy-input').value.trim();
  if (proxyMode === 'clear') {
    payload.proxy_url = '';
  } else if (proxyMode === 'set' && proxyValue) {
    payload.proxy_url = proxyValue;
  }
  try {
    if (editing) {
      payload.version = editing.version;
      await apiRequest(`/api/v1/accounts/${editing.id}`, { method: 'PUT', body: payload });
    } else {
      await apiRequest('/api/v1/accounts', { method: 'POST', body: payload });
    }
    closeAccountModal();
    showToast(editing ? '账号已更新' : '账号已创建');
    await refreshAll();
  } catch (error) {
    if (error.status === 409) {
      showAccountFormError('已被其他管理员修改，请刷新后重试', true);
    } else {
      showAccountFormError(error.message);
    }
  }
}

async function deleteAccount(account) {
  if (!window.confirm(`确认删除账号 ${account.login}（#${account.id}）？`)) return;
  try {
    await apiRequest(`/api/v1/accounts/${account.id}?version=${encodeURIComponent(account.version)}`, {
      method: 'DELETE',
    });
    showToast('账号已删除');
    await refreshAll();
  } catch (error) {
    showToast(error.message, true);
  }
}

function renderClaimsTable(tbody, items) {
  if (!tbody) return;
  clearNode(tbody);
  if (!items || items.length === 0) {
    const row = createEl('tr');
    const cell = createEl('td', 'muted', '暂无数据');
    cell.colSpan = 6;
    row.appendChild(cell);
    tbody.appendChild(row);
    return;
  }
  for (const item of items) {
    const row = createEl('tr');
    row.appendChild(createEl('td', '', item.id));
    row.appendChild(createEl('td', '', item.account_id));
    row.appendChild(createEl('td', '', item.game_name || '-'));
    row.appendChild(createEl('td', '', item.drop_name || '-'));
    row.appendChild(createEl('td', 'wrap-cell', item.campaign_id || '-'));
    row.appendChild(createEl('td', '', formatTime(item.claimed_at)));
    tbody.appendChild(row);
  }
}

function renderAudits(items) {
  const tbody = $('audits-body');
  if (!tbody) return;
  clearNode(tbody);
  if (!items || items.length === 0) {
    const row = createEl('tr');
    const cell = createEl('td', 'muted', '暂无审计日志');
    cell.colSpan = 6;
    row.appendChild(cell);
    tbody.appendChild(row);
    return;
  }
  for (const item of items) {
    const row = createEl('tr');
    row.appendChild(createEl('td', '', item.id));
    row.appendChild(createEl('td', '', item.operator_label || '-'));
    row.appendChild(createEl('td', '', item.action || '-'));
    row.appendChild(createEl('td', '', item.target_id || '-'));
    row.appendChild(createEl('td', 'wrap-cell', item.detail || '-'));
    row.appendChild(createEl('td', '', formatTime(item.created_at)));
    tbody.appendChild(row);
  }
}

function renderSessions(items) {
  const tbody = $('sessions-body');
  if (!tbody) return;
  clearNode(tbody);
  if (!items || items.length === 0) {
    const row = createEl('tr');
    const cell = createEl('td', 'muted', '暂无有效会话');
    cell.colSpan = 8;
    row.appendChild(cell);
    tbody.appendChild(row);
    return;
  }
  for (const item of items) {
    const row = createEl('tr');
    row.appendChild(createEl('td', '', item.id));
    row.appendChild(createEl('td', '', item.operator_label || '-'));
    row.appendChild(createEl('td', '', item.remote_ip || '-'));
    row.appendChild(createEl('td', '', formatTime(item.created_at)));
    row.appendChild(createEl('td', '', formatTime(item.last_seen_at)));
    row.appendChild(createEl('td', '', formatTime(item.expires_at)));
    row.appendChild(createEl('td', '', item.is_current ? '当前' : '-'));
    const actionsCell = createEl('td');
    if (!item.is_current) {
      actionsCell.appendChild(actionButton('踢出', () => revokeSession(item.id), 'danger'));
    }
    row.appendChild(actionsCell);
    tbody.appendChild(row);
  }
}

async function revokeSession(sessionId) {
  try {
    await apiRequest(`/api/v1/auth/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE' });
    showToast('会话已踢出');
    await refreshAll();
  } catch (error) {
    showToast(error.message, true);
  }
}

function summaryItem(label, value) {
  const box = createEl('div', 'summary-item');
  box.appendChild(createEl('div', 'label', label));
  box.appendChild(createEl('div', 'value', value === undefined || value === null || value === '' ? '-' : value));
  return box;
}

function renderSingleSummary(account, runtime) {
  if (!account) return;
  $('single-title').textContent = `账号 #${account.id} · ${account.login}`;
  const grid = $('single-summary');
  clearNode(grid);
  grid.appendChild(summaryItem('login', account.login));
  grid.appendChild(summaryItem('启用', account.enabled ? '是' : '否'));
  grid.appendChild(summaryItem('代理（脱敏）', account.proxy_masked || '直连'));
  grid.appendChild(summaryItem('auth 令牌', account.has_auth_token ? '已配置' : '缺失'));
  grid.appendChild(summaryItem('Integrity 令牌', account.has_integrity_token
    ? `已配置（到期 ${formatTime(account.integrity_expires_at)}）`
    : '缺失'));
  grid.appendChild(summaryItem('版本', account.version));
  grid.appendChild(summaryItem('优先游戏', Array.isArray(account.priority_games) && account.priority_games.length > 0
    ? account.priority_games.join(', ')
    : '-'));
  grid.appendChild(summaryItem('最近更新', formatTime(account.updated_at)));
  if (runtime) {
    renderRuntime(runtime);
  }
}

function renderRuntime(runtime) {
  if (!runtime) return;
  const progress = $('single-progress');
  if (progress) {
    const game = runtime.active_game || '-';
    const channel = runtime.active_channel || '-';
    const drop = runtime.active_drop || '-';
    const lines = [
      `运行状态：${runtime.state || 'idle'}`,
      `当前游戏：${game} | 频道：${channel} | 掉宝：${drop}`,
      `观看进度：${runtime.current_minutes || 0} / ${runtime.required_minutes || 0} 分钟`,
      `心跳次数：${runtime.heartbeat_count || 0}（最近心跳：${formatTime(runtime.last_heartbeat_at)}）`,
    ];
    if (runtime.last_error) lines.push(`最近错误：${runtime.last_error}`);
    progress.textContent = lines.join('\n');
  }
  const logsNode = $('single-logs');
  if (logsNode) {
    const logs = Array.isArray(runtime.recent_logs) ? runtime.recent_logs.slice(-30) : [];
    logsNode.textContent = logs.length > 0 ? logs.join('\n') : '暂无日志';
  }
}

async function loadSingleAccount() {
  if (!EMBED_ACCOUNT_ID) return;
  try {
    const payload = await apiRequest(`/accounts/${EMBED_ACCOUNT_ID}/status`);
    renderSingleSummary(payload.account, payload.runtime);
    renderClaimsTable($('single-claims-body'), payload.recent_claims || []);
  } catch (error) {
    if (error.status === 401) {
      showLoginView();
      return;
    }
    if (error.status === 404) {
      showToast('账号不存在', true);
      return;
    }
    showToast(error.message, true);
  }
}

function closeEventSource() {
  if (appState.eventSource) {
    appState.eventSource.close();
    appState.eventSource = null;
  }
}

function connectAccountStream(accountId) {
  closeEventSource();
  const source = new EventSource(apiUrl(`/accounts/${accountId}/events`));
  appState.eventSource = source;
  const handleEvent = (event) => {
    try {
      const data = JSON.parse(event.data);
      if (data && data.state) {
        renderRuntime(data.state);
      }
      if (event.type === 'drop.claimed') {
        loadSingleAccount();
      }
    } catch (error) {
      // 忽略无法解析的事件
    }
  };
  source.addEventListener('snapshot', handleEvent);
  source.addEventListener('status', handleEvent);
  source.addEventListener('heartbeat', handleEvent);
  source.addEventListener('drop.claimed', handleEvent);
}

function stopBrowserPolling() {
  if (appState.browserPollTimer) {
    clearInterval(appState.browserPollTimer);
    appState.browserPollTimer = null;
  }
}

async function refreshAfterLoginChange() {
  if (EMBED_ACCOUNT_ID) {
    await loadSingleAccount();
  } else {
    await refreshAll();
  }
}

function openLoginModal(accountId) {
  appState.loginAccountId = accountId;
  stopBrowserPolling();
  appState.browserSessionId = null;
  $('login-modal-title').textContent = `账号 #${accountId} 登录授权`;
  const frame = $('browser-login-frame');
  if (frame) frame.src = 'about:blank';
  $('browser-login-frame-wrap').classList.add('hidden');
  const link = $('browser-login-link');
  if (link) {
    link.classList.add('hidden');
    link.href = '#';
  }
  $('browser-login-status').textContent = '';
  $('browser-login-open').disabled = false;
  $('browser-login-close').classList.add('hidden');
  $('token-input').value = '';
  $('helper-output').classList.add('hidden');
  $('helper-output-text').textContent = '';
  $('login-modal').classList.remove('hidden');
}

function closeLoginModal() {
  stopBrowserPolling();
  if (appState.browserSessionId) {
    closeBrowserSession();
  }
  $('login-modal').classList.add('hidden');
  appState.loginAccountId = null;
}

async function startBrowserLogin() {
  const accountId = appState.loginAccountId;
  if (!accountId) return;
  $('browser-login-open').disabled = true;
  try {
    const created = await apiRequest(`/api/v1/accounts/${accountId}/login/browser`, { method: 'POST' });
    appState.browserSessionId = created.session_id;
    const entryPath = created.entry_path || '';
    $('browser-login-frame').src = entryPath;
    $('browser-login-frame-wrap').classList.remove('hidden');
    const link = $('browser-login-link');
    link.href = entryPath;
    link.classList.remove('hidden');
    $('browser-login-status').textContent = `会话 ${created.session_id} 已创建，有效期至 ${formatTime(created.expires_at)}`;
    $('browser-login-close').classList.remove('hidden');
    startBrowserPolling(created.session_id);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    $('browser-login-open').disabled = false;
  }
}

function startBrowserPolling(sessionId) {
  stopBrowserPolling();
  const tick = async () => {
    try {
      const status = await apiRequest(`/api/v1/browser-sessions/${sessionId}`);
      $('browser-login-status').textContent = `登录会话状态：${status.status}`;
      if (status.status === 'completed') {
        stopBrowserPolling();
        appState.browserSessionId = null;
        $('browser-login-frame-wrap').classList.add('hidden');
        $('browser-login-close').classList.add('hidden');
        showToast('浏览器登录完成，凭据已加密保存');
        await refreshAfterLoginChange();
      } else if (status.status === 'expired' || status.status === 'error') {
        stopBrowserPolling();
        appState.browserSessionId = null;
        $('browser-login-close').classList.add('hidden');
        showToast(`登录会话已结束：${status.status}`, true);
      }
    } catch (error) {
      if (error.status === 404) {
        stopBrowserPolling();
        appState.browserSessionId = null;
      }
    }
  };
  appState.browserPollTimer = setInterval(tick, 3000);
  tick();
}

async function closeBrowserSession() {
  const sid = appState.browserSessionId;
  stopBrowserPolling();
  appState.browserSessionId = null;
  $('browser-login-frame-wrap').classList.add('hidden');
  $('browser-login-close').classList.add('hidden');
  if (!sid) return;
  try {
    await apiRequest(`/api/v1/browser-sessions/${encodeURIComponent(sid)}`, { method: 'DELETE' });
    showToast('浏览器会话已关闭');
  } catch (error) {
    showToast(error.message, true);
  }
}

async function submitTokenLogin() {
  const accountId = appState.loginAccountId;
  const authToken = $('token-input').value.trim();
  if (!accountId) return;
  if (!authToken) {
    showToast('请输入 auth-token', true);
    return;
  }
  try {
    const result = await apiRequest(`/api/v1/accounts/${accountId}/login/token`, {
      method: 'POST',
      body: { auth_token: authToken, trigger_integrity_refresh: true },
    });
    $('token-input').value = '';
    showToast(`auth-token 已导入，Integrity 状态：${result.integrity_status}`);
    await refreshAfterLoginChange();
  } catch (error) {
    showToast(error.message, true);
  }
}

async function issueHelperToken() {
  const accountId = appState.loginAccountId;
  if (!accountId) return;
  try {
    const result = await apiRequest(`/api/v1/accounts/${accountId}/login/helper-token`, { method: 'POST' });
    const text = [
      `上报地址：${result.report_url}`,
      `一次性口令：${result.token}`,
      `有效期至：${formatTime(result.expires_at)}`,
    ].join('\n');
    $('helper-output-text').textContent = text;
    $('helper-output').classList.remove('hidden');
  } catch (error) {
    showToast(error.message, true);
  }
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      showToast('已复制到剪贴板');
      return;
    }
  } catch (error) {
    // 降级到 execCommand
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  document.body.appendChild(textarea);
  textarea.select();
  try {
    document.execCommand('copy');
    showToast('已复制到剪贴板');
  } catch (error) {
    showToast('复制失败，请手动选择文本', true);
  }
  textarea.remove();
}

async function openDiagnostics() {
  try {
    const text = await apiRequest('/api/v1/diagnostics');
    $('diagnostics-text').textContent = typeof text === 'string' ? text : JSON.stringify(text);
    $('diagnostics-modal').classList.remove('hidden');
  } catch (error) {
    showToast(error.message, true);
  }
}

function switchTab(tabName) {
  document.querySelectorAll('#main-tabs button').forEach((button) => {
    button.classList.toggle('active', button.dataset.tab === tabName);
  });
  ['accounts', 'claims', 'audits', 'sessions'].forEach((name) => {
    const panel = $(`tab-${name}`);
    if (panel) panel.classList.toggle('hidden', name !== tabName);
  });
}

function bindStaticEvents() {
  $('login-form').addEventListener('submit', handleLogin);
  $('btn-logout').addEventListener('click', handleLogout);
  $('btn-refresh').addEventListener('click', () => {
    refreshAll();
  });
  $('btn-open-diagnostics').addEventListener('click', openDiagnostics);
  $('diagnostics-modal-close').addEventListener('click', () => {
    $('diagnostics-modal').classList.add('hidden');
  });
  $('diagnostics-copy').addEventListener('click', () => {
    copyText($('diagnostics-text').textContent || '');
  });
  $('btn-create-account').addEventListener('click', () => openAccountModal(null));
  $('account-form').addEventListener('submit', submitAccountForm);
  document.querySelectorAll('[data-close-account-modal]').forEach((button) => {
    button.addEventListener('click', closeAccountModal);
  });
  $('btn-conflict-refresh').addEventListener('click', async () => {
    closeAccountModal();
    await refreshAll();
  });
  $('login-modal-close').addEventListener('click', closeLoginModal);
  $('browser-login-open').addEventListener('click', startBrowserLogin);
  $('browser-login-close').addEventListener('click', closeBrowserSession);
  $('token-submit').addEventListener('click', submitTokenLogin);
  $('helper-issue').addEventListener('click', issueHelperToken);
  $('helper-copy').addEventListener('click', () => {
    copyText($('helper-output-text').textContent || '');
  });
  $('btn-single-login').addEventListener('click', () => {
    if (EMBED_ACCOUNT_ID) openLoginModal(EMBED_ACCOUNT_ID);
  });
  document.querySelectorAll('[data-single-action]').forEach((button) => {
    button.addEventListener('click', () => {
      if (EMBED_ACCOUNT_ID) runAccountAction(EMBED_ACCOUNT_ID, button.dataset.singleAction);
    });
  });
  document.querySelectorAll('#main-tabs button').forEach((button) => {
    button.addEventListener('click', () => switchTab(button.dataset.tab));
  });
}

function applyEmbeddedMode() {
  if (!EMBED_ACCOUNT_ID) return;
  const tabs = $('main-tabs');
  if (tabs) tabs.classList.add('hidden');
  ['tab-accounts', 'tab-claims', 'tab-audits', 'tab-sessions'].forEach((id) => {
    const panel = $(id);
    if (panel) panel.classList.add('hidden');
  });
  const single = $('single-account');
  if (single) single.classList.remove('hidden');
  const back = $('single-back-link');
  if (back) back.href = apiUrl('/admin');
}

async function init() {
  bindStaticEvents();
  applyEmbeddedMode();
  try {
    const sessions = await apiRequest('/api/v1/auth/sessions');
    const current = (sessions.sessions || []).find((item) => item.is_current);
    if (current) {
      const operatorNode = $('operator-label');
      if (operatorNode) operatorNode.textContent = `操作者：${current.operator_label || 'admin'}`;
    }
    await enterApp();
  } catch (error) {
    showLoginView();
  }
}

document.addEventListener('DOMContentLoaded', init);
