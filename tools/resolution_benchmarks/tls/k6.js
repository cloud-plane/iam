// mTLS load script: one scenario, mutual TLS 1.3 with a client certificate.
// Env: TARGET (service name), EP (noop|bound), VUS, DUR (seconds),
//      REUSE (1 = keep connections alive, 0 = new TLS handshake per request).
import http from 'k6/http';
import { check } from 'k6';

export const options = {
  scenarios: { s: { executor: 'constant-vus', vus: +__ENV.VUS, duration: `${__ENV.DUR || 30}s` } },
  insecureSkipTLSVerify: true,
  noConnectionReuse: __ENV.REUSE === '0',
  tlsAuth: [{ cert: open('/certs/client.crt'), key: open('/certs/client.key') }],
  summaryTrendStats: ['avg', 'p(95)'],
};

export default function () {
  const r = http.get(`https://${__ENV.TARGET}:8443/${__ENV.EP}`);
  check(r, { ok: (r) => r.status === 200 });
}

export function handleSummary(data) {
  const dur = Number(__ENV.DUR || 30);
  const n = data.metrics.http_reqs.values.count;
  const c = data.metrics.checks.values;
  return { stdout: `RESULT reqs=${n} rps=${Math.round(n / dur)} ` +
    `p95_ms=${data.metrics.http_req_duration.values['p(95)'].toFixed(2)} ` +
    `checks_failed=${c.fails}\n` };
}
