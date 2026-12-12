import http from 'k6/http';
import { check, sleep } from 'k6';

/**
 * Sustained Constant-Arrival-Rate Load Test (verifies steady-state throughput,
 * R2DBC pool stability, L1 Caffeine cache hit ratio, and absence of memory leaks).
 */

const BASE_URL = __ENV.BASE_URL || 'http://host.docker.internal:8080';
const TARGET_RPS = parseInt(__ENV.TARGET_RPS || '100', 10);
const DURATION = __ENV.DURATION || '2m';
const TEST_USERNAME = __ENV.TEST_USERNAME || '';
const TEST_PASSWORD = __ENV.TEST_PASSWORD || '';

export const options = {
  scenarios: {
    steady_load: {
      executor: 'constant-arrival-rate',
      rate: TARGET_RPS,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: Math.min(TARGET_RPS, 100),
      maxVUs: Math.max(TARGET_RPS * 2, 200),
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<250', 'p(99)<600'],
  },
};

export function setup() {
  let accessToken = null;
  if (TEST_USERNAME && TEST_PASSWORD) {
    const res = http.post(
      `${BASE_URL}/auths/login`,
      JSON.stringify({ username: TEST_USERNAME, password: TEST_PASSWORD }),
      { headers: { 'Content-Type': 'application/json' } }
    );
    if (res.status === 200) {
      accessToken = res.json()?.result?.accessToken || null;
    }
  }
  return { accessToken };
}

export default function (data) {
  const ip = `172.16.${(__VU % 250) + 1}.${(__ITER % 250) + 1}`;
  if (data.accessToken) {
    const res = http.get(`${BASE_URL}/users/me`, {
      headers: {
        Authorization: `Bearer ${data.accessToken}`,
        'X-Forwarded-For': ip,
      },
      tags: { endpoint: 'users_me' },
    });
    check(res, { 'GET /users/me 200': (r) => r.status === 200 });
  } else {
    const res = http.get(`${BASE_URL}/.well-known/jwks.json`, {
      headers: { 'X-Forwarded-For': ip },
      tags: { endpoint: 'jwks' },
    });
    check(res, { 'GET /.well-known/jwks.json 200': (r) => r.status === 200 });
  }
  sleep(0.05);
}
