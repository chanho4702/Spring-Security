// ─────────────────────────────────────────────────────────────
// Spring Security 이관 실습 프론트엔드 (5단계)
//  - Access Token : JS 메모리(state.token)에만 보관. localStorage 금지.
//  - Refresh Token: 서버가 HttpOnly 쿠키로 내려줌 → JS는 값을 못 만짐. 브라우저가 자동 첨부.
//  - 모든 fetch 는 credentials:'include' 로 쿠키를 주고받고, wireLog 로 화면에 기록한다.
//  - 4단계 대비: 토큰 취급은 동일. 추가로 /api/admin 으로 '권한(Role) 기반 접근'(403 vs 200)을 본다.
// ─────────────────────────────────────────────────────────────

const state = {
  token: null,          // 현재 Access Token (JS 메모리에만!)
  exp: null,            // AT 만료 시각(epoch sec)
  timer: null,          // 카운트다운 타이머
  rtFingerprint: null,  // 서버가 알려준 RT 지문(토큰 본체 아님). 회전하면 바뀐다.
  lastUsedToken: null,  // 로그아웃 직후 '무효화 확인'용으로 들고 있는 직전 AT
};

const $ = (id) => document.getElementById(id);

// base64url → 문자열 (페이로드를 브라우저에서 직접 디코드)
function base64UrlDecode(part) {
  let b64 = part.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function prettyJson(str) {
  try { return JSON.stringify(JSON.parse(str), null, 2); }
  catch { return str; }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
}

// ── 통신 로그 ────────────────────────────────────────────────
function wireLog({ method, url, reqHeaders, reqBody, status, resBody }) {
  const log = $('wireLog');
  const empty = log.querySelector('.empty');
  if (empty) empty.remove();

  const entry = document.createElement('div');
  entry.className = 'wire-entry';
  const ok = status >= 200 && status < 300;
  const headerLines = Object.entries(reqHeaders || {}).map(([k, v]) => `${k}: ${v}`).join('\n');

  entry.innerHTML = `
    <div class="wire-req">
      <span class="badge badge-req">REQUEST</span>
      <code>${method} ${url}</code>
      <pre>${headerLines ? escapeHtml(headerLines) + '\n' : ''}${reqBody ? '\n' + escapeHtml(reqBody) : ''}</pre>
    </div>
    <div class="wire-res">
      <span class="badge ${ok ? 'badge-ok' : 'badge-err'}">RESPONSE ${status}</span>
      <pre>${escapeHtml(resBody)}</pre>
    </div>`;
  log.prepend(entry);
}

// fetch 래퍼: credentials:'include' 로 쿠키 동행 + 요청/응답 자동 로그.
async function apiFetch(method, url, { headers = {}, body } = {}) {
  const opts = { method, headers: { ...headers }, credentials: 'include' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(url, opts);
  const text = await res.text();
  wireLog({
    method, url,
    reqHeaders: opts.headers, reqBody: opts.body,
    status: res.status, resBody: prettyJson(text),
  });
  let json = null;
  try { json = JSON.parse(text); } catch { /* 비-JSON */ }
  return { status: res.status, json, text };
}

// ── 토큰 표시 ────────────────────────────────────────────────
// 로그인/회전 응답을 받아 화면 전체를 갱신한다.
function applyTokenResponse(json) {
  state.token = json.accessToken;
  state.rtFingerprint = json.refreshTokenFingerprint;

  // 카드들 열기
  ['storeCard', 'tokenCard', 'callCard', 'roleCard', 'reuseCard', 'logoutCard'].forEach((id) => $(id).hidden = false);

  // ② 저장위치 탐정
  $('atPeek').textContent = json.accessToken.slice(0, 48) + ' …(메모리에 있음)';
  $('rtFp').textContent = json.refreshTokenFingerprint;

  // ③ AT 해부
  const [h, p, s] = json.accessToken.split('.');
  $('rawToken').innerHTML =
    `<span class="t-header">${h}</span>.<span class="t-payload">${p}</span>.<span class="t-signature">${s}</span>`;
  $('decodedHeader').textContent = prettyJson(base64UrlDecode(h));
  const payloadStr = base64UrlDecode(p);
  $('decodedPayload').textContent = prettyJson(payloadStr);

  state.exp = JSON.parse(payloadStr).exp;
  startCountdown();
}

function startCountdown() {
  clearInterval(state.timer);
  const tick = () => {
    const remain = state.exp - Math.floor(Date.now() / 1000);
    const el = $('countdown');
    if (remain > 0) {
      el.textContent = remain + '초';
      el.className = 'countdown' + (remain <= 10 ? ' warn' : '');
    } else {
      el.textContent = '만료됨 ⛔ (이제 /api/me 는 EXPIRED → 갱신 필요)';
      el.className = 'countdown expired';
      clearInterval(state.timer);
    }
  };
  tick();
  state.timer = setInterval(tick, 1000);
}

// ── ① 로그인 / 회원가입 ──────────────────────────────────────
$('loginBtn').onclick = async () => {
  const { status, json } = await apiFetch('POST', '/api/auth/login', {
    body: { username: $('username').value, password: $('password').value },
  });
  const st = $('loginStatus');
  if (status === 200) {
    st.className = 'status ok';
    st.textContent = `로그인 성공 · AT ${json.expiresIn}초 / RT ${json.refreshExpiresIn}초 · RT지문=${json.refreshTokenFingerprint}`;
    applyTokenResponse(json);
  } else {
    st.className = 'status err';
    st.textContent = `로그인 실패 (${status}) · code=${json?.code} · ${json?.message || ''}`;
  }
};

$('signupBtn').onclick = async () => {
  const { status, json } = await apiFetch('POST', '/api/auth/signup', {
    body: { username: $('username').value, password: $('password').value },
  });
  const st = $('loginStatus');
  st.className = 'status ' + (status === 201 ? 'ok' : 'err');
  st.textContent = status === 201
    ? `회원가입 완료: ${json.username} — 이제 로그인하세요`
    : `회원가입 실패 (${status}) · ${json?.message || ''}`;
};

// ── ② 쿠키 훔쳐보기: HttpOnly 라 RT 가 안 보인다 ──────────────
$('stealBtn').onclick = () => {
  const cookie = document.cookie; // HttpOnly 쿠키는 여기에 안 나온다
  const el = $('stealResult');
  const hasRt = cookie.includes('REFRESH_TOKEN');
  el.className = 'status ' + (hasRt ? 'err' : 'ok');
  el.textContent =
    `document.cookie = "${cookie || '(빈 문자열)'}"\n` +
    (hasRt
      ? '⚠️ RT가 보입니다! HttpOnly가 안 걸린 상태 — XSS로 탈취 가능'
      : '✅ RT(REFRESH_TOKEN)가 안 보이죠? HttpOnly라 JS가 못 읽습니다.\n' +
        '   → 페이지에 악성 스크립트(XSS)가 끼어들어도 RT는 못 훔칩니다.');
};

// ── ④ 보호 API 호출 (+ 만료 시 자동 갱신) ────────────────────
async function callMe(token) {
  return apiFetch('GET', '/api/me', { headers: { Authorization: 'Bearer ' + token } });
}

$('callOk').onclick = async () => {
  state.lastUsedToken = state.token;
  let { status, json } = await callMe(state.token);

  // 자동 갱신: AT가 만료(EXPIRED)면 RT로 새 AT를 받고 한 번 재시도한다(silent refresh).
  if (status === 401 && json?.code === 'EXPIRED' && $('autoRefresh').checked) {
    renderCall(status, json, '⏳ AT 만료 감지 → 자동으로 RT 갱신 시도...');
    const ok = await doRefresh();
    if (ok) {
      ({ status, json } = await callMe(state.token));
      renderCall(status, json, '🔄 자동 갱신 후 재시도 결과:');
      return;
    }
  }
  renderCall(status, json);
};

function renderCall(status, json, prefix) {
  const el = $('callResult');
  const ok = status === 200;
  el.className = 'status ' + (ok ? 'ok' : 'err');
  el.textContent = (prefix ? prefix + '\n' : '') +
    (ok
      ? `✅ ${status} · ${json.message} (username=${json.username}, role=${json.role}, authorities=${JSON.stringify(json.authorities)})`
      : `⛔ ${status} · code=${json?.code} · ${json?.message}`);
}

// ── ⑤ 권한(Role) 기반 접근 — Method Security ────────────────
$('adminBtn').onclick = async () => {
  if (!state.token) { flash('adminResult', '먼저 로그인하세요'); return; }
  const { status, json } = await apiFetch('GET', '/api/admin', {
    headers: { Authorization: 'Bearer ' + state.token },
  });
  const el = $('adminResult');
  if (status === 200) {
    el.className = 'status ok';
    el.textContent = `✅ 200 · ${json.message}\n   → ROLE_ADMIN 권한이 확인되어 @PreAuthorize 를 통과했습니다.`;
  } else if (status === 403) {
    el.className = 'status err';
    el.textContent = `⛔ 403 Forbidden · code=${json?.code} · ${json?.message}\n` +
      '   → 인증은 됐지만(누군지는 앎) 권한이 부족 = 401이 아니라 403!\n' +
      '   admin/admin 으로 로그인하면 통과합니다.';
  } else {
    el.className = 'status err';
    el.textContent = `⛔ ${status} · code=${json?.code} · ${json?.message}`;
  }
};

// ── 회전(refresh) ────────────────────────────────────────────
async function doRefresh() {
  const prevFp = state.rtFingerprint;
  const { status, json } = await apiFetch('POST', '/api/auth/refresh');
  const el = $('rotateResult');
  if (status === 200) {
    applyTokenResponse(json);
    el.className = 'status ok';
    el.textContent = `🔄 회전 성공 · RT지문 ${prevFp} → ${json.refreshTokenFingerprint}\n` +
      '   (옛 RT는 폐기됨. 새 AT/RT 발급. 쿠키도 새 RT로 교체됨)';
    return true;
  } else {
    el.className = 'status err';
    el.textContent = `⛔ 갱신 실패 ${status} · code=${json?.code} · ${json?.message}`;
    return false;
  }
}
$('refreshBtn').onclick = doRefresh;

// ── ⑥ 재사용 탐지 시뮬레이션 ─────────────────────────────────
$('reuseBtn').onclick = async () => {
  const { status, json } = await apiFetch('POST', '/api/auth/demo/reuse');
  const box = $('reuseSteps');
  if (status !== 200 || !Array.isArray(json)) {
    box.innerHTML = `<div class="status err">시뮬레이션 실패 (${status})</div>`;
    return;
  }
  box.innerHTML = json.map((s) => `
    <div class="step-item ${s.ok ? 'step-ok' : 'step-bad'}">
      <div class="step-title">${escapeHtml(s.title)}</div>
      <div class="step-detail">${escapeHtml(s.detail)}</div>
      <div class="step-rt">RT: <code>${escapeHtml(s.rt)}</code></div>
    </div>`).join('');
};

// ── ⑦ 로그아웃 & 무효화 확인 ─────────────────────────────────
$('logoutBtn').onclick = async () => {
  state.lastUsedToken = state.token; // 무효화 확인용으로 직전 AT 보관
  const { status, json } = await apiFetch('POST', '/api/auth/logout', {
    headers: state.token ? { Authorization: 'Bearer ' + state.token } : {},
  });
  clearInterval(state.timer);
  state.token = null;
  const el = $('logoutResult');
  el.className = 'status ' + (status === 200 ? 'ok' : 'err');
  el.textContent = status === 200
    ? `🚪 ${json.message} · RT무효화=${json.refreshTokenRevoked} · AT블랙리스트=${json.accessTokenBlacklisted}\n` +
      '   이제 아래 두 버튼으로 "정말 죽었는지" 확인해 보세요.'
    : `로그아웃 실패 (${status})`;
};

// 로그아웃했던 AT 로 보호 API 호출 → 만료 전이라도 REVOKED 로 거절되어야 정상
$('afterLogoutCall').onclick = async () => {
  if (!state.lastUsedToken) { flash('logoutResult', '먼저 로그인→로그아웃을 해보세요'); return; }
  const { status, json } = await callMe(state.lastUsedToken);
  const el = $('logoutResult');
  el.className = 'status ' + (status === 200 ? 'err' : 'ok');
  el.textContent = status === 200
    ? `❌ ${status} · 아직 통과됨?! 블랙리스트가 안 먹혔습니다`
    : `✅ ${status} · code=${json?.code} · ${json?.message}\n   → 서명·만료는 멀쩡한 AT인데 블랙리스트(jti)로 거절됨!`;
};

// 폐기된 RT 로 갱신 시도 → 401
$('afterLogoutRefresh').onclick = async () => {
  const { status, json } = await apiFetch('POST', '/api/auth/refresh');
  const el = $('logoutResult');
  el.className = 'status ' + (status === 200 ? 'err' : 'ok');
  el.textContent = status === 200
    ? `❌ ${status} · 갱신이 됐다?! RT가 안 죽었습니다`
    : `✅ ${status} · code=${json?.code} · ${json?.message}\n   → RT 패밀리가 무효화돼 더는 회전 불가`;
};

function flash(elId, msg) {
  const el = $(elId);
  el.className = 'status err';
  el.textContent = msg;
}

$('clearLog').onclick = () => {
  $('wireLog').innerHTML = '<div class="empty">아직 통신 기록이 없습니다.</div>';
};
