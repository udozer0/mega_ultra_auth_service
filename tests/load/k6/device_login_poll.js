import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter } from 'k6/metrics';

export const options = {
  vus: 10,
  iterations: 10,
  thresholds: {
    http_req_failed: ['rate<0.01'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8081';

const approvedCount = new Counter('device_login_approved_responses');

function randSuffix() {
  return `${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
}

export function setup() {
  const masterKey = `MK_DLP_${randSuffix()}`;
  const password = 'correct_password_123';

  let r = http.post(`${BASE_URL}/auth/register`, JSON.stringify({ masterKey, password }), {
    headers: { 'Content-Type': 'application/json' },
  });
  check(r, { 'register 201': (x) => x.status === 201 });

  r = http.post(`${BASE_URL}/auth/login`, JSON.stringify({ masterKey, password, deviceId: 'k6-dev-b' }), {
    headers: { 'Content-Type': 'application/json' },
  });
  check(r, { 'login 200': (x) => x.status === 200 });

  const accessB = r.json().accessToken;

  r = http.post(`${BASE_URL}/auth/device-login/start`, JSON.stringify({ deviceId: 'k6-dev-a' }), {
    headers: { 'Content-Type': 'application/json' },
  });
  check(r, { 'start 201': (x) => x.status === 201 });

  const startBody = r.json();
  const requestId = startBody.requestId;
  const code = startBody.code;

  r = http.post(`${BASE_URL}/auth/device-login/approve`, JSON.stringify({ requestId, code }), {
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessB}` },
  });
  check(r, { 'approve 200': (x) => x.status === 200 });

  return { requestId, code };
}

export default function (data) {
  const url = `${BASE_URL}/auth/device-login/poll?requestId=${data.requestId}&code=${data.code}`;
  const r = http.get(url);

  if (r.status === 200) {
    const body = r.json();
    if (body.status === 'approved') {
      approvedCount.add(1);
      check(r, { 'approved has tokens': (x) => !!x.json().accessToken && !!x.json().refreshToken });
    } else {
      check(r, { 'pending is allowed': (x) => x.json().status === 'pending' });
    }
  } else {
    check(r, {
      'expected 400 or 429': (x) => x.status === 400 || x.status === 429,
      'no 5xx': (x) => x.status < 500,
    });
  }

  sleep(0.05);
}

export function handleSummary(data) {
  const approved = data.metrics.device_login_approved_responses
    ? data.metrics.device_login_approved_responses.values.count
    : 0;

  if (approved > 1) {
    throw new Error(`device-login poll returned approved ${approved} times (expected <= 1)`);
  }

  return { stdout: JSON.stringify({ ok: true, device_login_approved_responses: approved }, null, 2) };
}
