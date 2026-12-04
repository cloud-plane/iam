// Authentication hot-path load script. One constant-VU scenario per
// (endpoint, concurrency) step, run one after another, so each step has the
// pod to itself. Prints a requests/s table at the end.
//
// Env: BASE (target URL), STEPS (comma list of VUs), DUR (seconds per step).
import http from 'k6/http';
import { check } from 'k6';

const base = __ENV.BASE;
const steps = (__ENV.STEPS || '16,64').split(',').map(Number);
const dur = Number(__ENV.DUR || 15);
const gap = 3; // seconds between steps
const eps = ['noop', 'verify', 'validate'];

const scenarios = {};
const thresholds = {};
eps.forEach((ep, i) => {
  steps.forEach((vus, j) => {
    scenarios[`${ep}_${vus}`] = {
      executor: 'constant-vus', vus, duration: `${dur}s`,
      startTime: `${(i * steps.length + j) * (dur + gap)}s`,
      env: { EP: ep }, tags: { ep, vus: String(vus) },
    };
    // Empty thresholds make k6 keep per-step sub-metrics in the summary.
    thresholds[`http_reqs{ep:${ep},vus:${vus}}`] = ['count>=0'];
    thresholds[`http_req_duration{ep:${ep},vus:${vus}}`] = ['p(95)>=0'];
  });
});

export const options = { scenarios, thresholds, summaryTrendStats: ['avg', 'p(95)'] };

export default function () {
  const r = http.get(`${base}/${__ENV.EP}`);
  check(r, { ok: (r) => r.status === 200 });
}

export function handleSummary(data) {
  let out = `\nTARGET ${base}\nendpoint   vus   req/s    p95 ms\n`;
  eps.forEach((ep) => steps.forEach((vus) => {
    const n = data.metrics[`http_reqs{ep:${ep},vus:${vus}}`].values.count;
    const p = data.metrics[`http_req_duration{ep:${ep},vus:${vus}}`].values['p(95)'];
    out += `${ep.padEnd(10)} ${String(vus).padEnd(5)} ${String(Math.round(n / dur)).padEnd(8)} ${p.toFixed(2)}\n`;
  }));
  const c = data.metrics.checks.values;
  out += `checks passed: ${c.passes} of ${c.passes + c.fails}\n`;
  return { stdout: out };
}
