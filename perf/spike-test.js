import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';

/**
 * High-concurrency Spike Test simulating sudden simultaneous traffic bursts
 * (comparable to Apache JMeter multi-thread / distributed spike testing).
 *
 * Environment variables:
 *   BASE_URL        - Target IAM service URL (default: http://host.docker.internal:8080)
 *   PEAK_VUS        - Simultaneous virtual users at spike peak (default: 200)
 *   TEST_USERNAME   - Optional pre-existing user for login + /users/me authenticated flows
 *   TEST_PASSWORD   - Password for TEST_USERNAME
 *   ADMIN_TOKEN     - Optional Admin Bearer JWT to also include /api/users/bulk spike submissions
 */

const BASE_URL = __ENV.BASE_URL || 'http://host.docker.internal:8080';
const PEAK_VUS = parseInt(__ENV.PEAK_VUS || '200', 10);
const TEST_USERNAME = __ENV.TEST_USERNAME || '';
const TEST_PASSWORD = __ENV.TEST_PASSWORD || '';
const ADMIN_TOKEN = __ENV.ADMIN_TOKEN || '';

const jwksLatency = new Trend('iam_jwks_duration_ms', true);
const profileLatency = new Trend('iam_profile_me_duration_ms', true);
const loginLatency = new Trend('iam_login_duration_ms', true);
const bulkLatency = new Trend('iam_bulk_submit_duration_ms', true);
const rateLimitedCount = new Counter('iam_rate_limited_responses');
const circuitOpenCount = new Counter('iam_circuit_open_responses');
const successRate = new Rate('iam_request_success_rate');

export const options = {
  scenarios: {
    // Sudden spike: 10 -> PEAK_VUS simultaneous users in 10s, hold 30s, ramp down
    sudden_spike: {
      executor: 'ramping-vus',
      startVUs: 10,
      stages: [
        { duration: '15s', target: 20 },       // warm-up
        { duration: '10s', target: PEAK_VUS }, // sharp spike!
        { duration: '30s', target: PEAK_VUS }, // sustained simultaneous burst
        { duration: '10s', target: 10 },       // rapid recovery
        { duration: '10s', target: 0 },        // cool-down
      ],
      gracefulRampDown: '10s',
    },
  },
  thresholds: {
    http_req_duration: ['p(95)<500', 'p(99)<1200'],
    iam_request_success_rate: ['rate>0.95'],
  },
};

export function setup() {
  let accessToken = null;

  // Verify service is reachable before firing spike
  const jwksRes = http.get(`${BASE_URL}/.well-known/jwks.json`);
  check(jwksRes, { 'setup: JWKS reachable (200)': (r) => r.status === 200 });

  if (TEST_USERNAME && TEST_PASSWORD) {
    const loginRes = http.post(
      `${BASE_URL}/auths/login`,
      JSON.stringify({ username: TEST_USERNAME, password: TEST_PASSWORD }),
      { headers: { 'Content-Type': 'application/json' } }
    );
    if (loginRes.status === 200) {
      try {
        const body = loginRes.json();
        accessToken = body?.result?.accessToken || null;
      } catch (_) {}
    }
  }

  return { accessToken };
}

export default function (data) {
  // Simulate distinct client IPs across VUs (as if coming from multiple machines/NAT gateways)
  const simulatedIp = `10.${(__VU % 250) + 1}.${(__ITER % 250) + 1}.${((__VU * 7) % 250) + 1}`;
  const commonHeaders = {
    'X-Forwarded-For': simulatedIp,
    'Content-Type': 'application/json',
  };

  // 1. High-frequency JWKS fetch (public read hot-path)
  const jwksRes = http.get(`${BASE_URL}/.well-known/jwks.json`, { headers: commonHeaders, tags: { endpoint: 'jwks' } });
  jwksLatency.add(jwksRes.timings.duration);
  const jwksOk = check(jwksRes, { 'JWKS 200': (r) => r.status === 200 });
  successRate.add(jwksOk);

  // 2. Authenticated /users/me hot-path (exercises RS256 verify + L1 Caffeine/Redis MGET + single-flight cache)
  if (data.accessToken) {
    const meRes = http.get(`${BASE_URL}/users/me`, {
      headers: { ...commonHeaders, Authorization: `Bearer ${data.accessToken}` },
      tags: { endpoint: 'users_me' },
    });
    profileLatency.add(meRes.timings.duration);
    trackResilienceStatus(meRes);
    const meOk = check(meRes, { 'GET /users/me 200': (r) => r.status === 200 });
    successRate.add(meOk);
  }

  // 3. Periodic login burst (10% of iterations when credentials supplied)
  if (TEST_USERNAME && TEST_PASSWORD && __ITER % 10 === 0) {
    const loginRes = http.post(
      `${BASE_URL}/auths/login`,
      JSON.stringify({ username: TEST_USERNAME, password: TEST_PASSWORD }),
      { headers: commonHeaders, tags: { endpoint: 'login' } }
    );
    loginLatency.add(loginRes.timings.duration);
    trackResilienceStatus(loginRes);
    const loginOk = check(loginRes, {
      'POST /auths/login 200 or 429': (r) => r.status === 200 || r.status === 429,
    });
    successRate.add(loginOk);
  }

  // 4. Optional Admin Bulk Async Job submission burst (2% of iterations)
  if (ADMIN_TOKEN && __ITER % 50 === 0) {
    const idempotencyKey = `k6-spike-${__VU}-${__ITER}-${Date.now()}`;
    const payload = JSON.stringify({
      options: { continueOnError: true },
      records: [
        {
          clientRefId: `REF-${__VU}-${__ITER}`,
          username: `k6user_${__VU}_${__ITER}_${Math.floor(Math.random() * 100000)}`,
          email: `k6user_${__VU}_${__ITER}_${Math.floor(Math.random() * 100000)}@loadtest.local`,
          password: 'SpikePassword123!',
        },
      ],
    });
    const bulkRes = http.post(`${BASE_URL}/api/users/bulk`, payload, {
      headers: {
        ...commonHeaders,
        Authorization: `Bearer ${ADMIN_TOKEN}`,
        'X-Idempotency-Key': idempotencyKey,
      },
      tags: { endpoint: 'bulk_submit' },
    });
    bulkLatency.add(bulkRes.timings.duration);
    trackResilienceStatus(bulkRes);
    const bulkOk = check(bulkRes, { 'POST /api/users/bulk 202': (r) => r.status === 202 });
    successRate.add(bulkOk);
  }

  sleep(0.1);
}

function trackResilienceStatus(res) {
  if (res.status === 429) {
    rateLimitedCount.add(1);
  } else if (res.status === 503) {
    circuitOpenCount.add(1);
  }
}
