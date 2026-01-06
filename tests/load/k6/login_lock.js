import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  vus: 5,
  duration: '10s',
  thresholds: {
    http_req_failed: ['rate<0.01'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8081';

function randSuffix() {
  return `${Date.now()}_${Math.floor(Math.random() * 1e9)}`;
}

export function setup() {
  const masterKey = `MK_LOAD_${randSuffix()}`;
  const password = 'correct_password_123';

  let r = http.post(`${BASE_URL}/auth/register`, JSON.stringify({ masterKey, password }), {
    headers: { 'Content-Type': 'application/json' },
  });
  check(r, { 'register status 201': (x) => x.status === 201 });

  return { masterKey, password };
}

export default function (data) {
  const payload = {
    masterKey: data.masterKey,
    password: 'wrong_password',
    deviceId: `k6-dev-${__VU}`,
  };

  const r = http.post(`${BASE_URL}/auth/login`, JSON.stringify(payload), {
    headers: { 'Content-Type': 'application/json' },
  });

  check(r, {
    'no 5xx': (x) => x.status < 500,
    '401 or 423': (x) => x.status === 401 || x.status === 423,
  });

  sleep(0.2);
}
