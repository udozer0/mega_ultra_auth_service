import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter } from 'k6/metrics';

export const options = {
  vus: 3,
  duration: '10s',
  thresholds: {
    http_req_failed: ['rate<0.01'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8081';

const reuseSuccess = new Counter('refresh_reuse_success');

let refreshToken = '';

function randSuffix() {
  return `${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
}

export function setup() {
  const masterKey = `MK_REFRESH_${randSuffix()}`;
  const password = 'correct_password_123';

  let r = http.post(`${BASE_URL}/auth/register`, JSON.stringify({ masterKey, password }), {
    headers: { 'Content-Type': 'application/json' },
  });
  check(r, { 'register 201': (x) => x.status === 201 });

  return { masterKey, password };
}

export default function (data) {
  if (!refreshToken) {
    const r = http.post(
      `${BASE_URL}/auth/login`,
      JSON.stringify({ masterKey: data.masterKey, password: data.password, deviceId: `k6-dev-${__VU}` }),
      { headers: { 'Content-Type': 'application/json' } }
    );
    check(r, { 'login 200': (x) => x.status === 200 });
    refreshToken = r.json().refreshToken;
  }

  const oldRefresh = refreshToken;

  let r = http.post(`${BASE_URL}/auth/refresh`, JSON.stringify({ refreshToken: oldRefresh }), {
    headers: { 'Content-Type': 'application/json' },
  });

  check(r, { 'refresh 200': (x) => x.status === 200 });

  const newRefresh = r.json().refreshToken;
  refreshToken = newRefresh;

  r = http.post(`${BASE_URL}/auth/refresh`, JSON.stringify({ refreshToken: oldRefresh }), {
    headers: { 'Content-Type': 'application/json' },
  });

  if (r.status === 200) {
    reuseSuccess.add(1);
  }

  check(r, {
    'reuse must be 401': (x) => x.status === 401,
    'no 5xx': (x) => x.status < 500,
  });

  sleep(0.1);
}

export function handleSummary(data) {
  const reuse = data.metrics.refresh_reuse_success ? data.metrics.refresh_reuse_success.values.count : 0;
  if (reuse > 0) {
    throw new Error(`refresh reuse succeeded ${reuse} times`);
  }
  return { stdout: JSON.stringify({ ok: true, refresh_reuse_success: reuse }, null, 2) };
}
