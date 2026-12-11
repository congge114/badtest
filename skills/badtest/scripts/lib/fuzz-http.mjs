import { stackTrace } from './fuzz-cli.mjs';
import { makeFinding } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const loopbackHosts = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const loopbackError = 'fuzz-http 仅允许测试本机回环地址（127.0.0.1 / localhost / ::1）';

export function assertLoopbackUrl(urlStr) {
  if (typeof urlStr !== 'string') throw new Error(loopbackError);
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new Error(loopbackError);
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || !loopbackHosts.has(parsed.hostname)) {
    throw new Error(loopbackError);
  }
  return parsed;
}

export function isHttpRoute(route) {
  return typeof route === 'string' && route.startsWith('/') &&
    !/[\\\u0000-\u001f\u007f]/.test(route) && !route.startsWith('//');
}

export async function fuzzHttp(urlStr, opts = {}) {
  const { mode = 'standard', timeoutMs = 4000 } = opts;
  const base = assertLoopbackUrl(urlStr);
  const routes = opts.routes?.length ? opts.routes : ['/'];
  const resolveRoute = (route) => {
    if (!isHttpRoute(route)) throw new Error('fuzz-http 路径必须以 / 开头并指向同一本机服务');
    return new URL(route, base);
  };
  const targets = routes.map(resolveRoute);
  const checks = [];
  const findings = [];
  const add = (ruleId, severity, category, title, evidence, status = 'VERIFIED_FAIL') => {
    findings.push(makeFinding({ ruleId, severity, category, title, status, evidence,
      confidence: 'HIGH', os: [hostOs], file: urlStr }));
  };
  const result = (blocker = false) => ({
    target: urlStr, hostOs, mode, casesRun: checks.length,
    passed: checks.filter(check => check.passed).length, blocker, findings, checks,
  });
  async function request(target, options) {
    try {
      const response = await fetch(target, {
        ...options, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
      });
      return { status: response.status, body: await response.text() };
    } catch (error) {
      return { error: error.cause?.code ?? error.name };
    }
  }
  function record(name, outcome, passed) {
    checks.push({ name, passed, ...(outcome.error ? { error: outcome.error } : { status: outcome.status }) });
  }
  function checkInput(name, route, outcome, ruleId) {
    const evidence = name + ' · ' + route + ' · HTTP ' + outcome.status;
    const serverError = outcome.status >= 500;
    const exposedStack = stackTrace.test(outcome.body ?? '');
    if (serverError) add(ruleId, 'P1-Critical', 'FOOLPROOF', '异常请求触发 HTTP 5xx', evidence);
    if (exposedStack) add('HTTP_RAW_STACKTRACE', 'P2-Major', 'UX_ERROR', 'HTTP 响应暴露原始异常堆栈', evidence);
    record(name, outcome, !outcome.error && !serverError && !exposedStack);
  }

  const first = targets[0];
  const baseline = await request(first);
  record('baseline', baseline, !baseline.error);
  if (baseline.error) {
    add('HTTP_SERVER_UNREACHABLE', 'P2-Major', 'FOOLPROOF', '本机 HTTP 服务无法访问',
      baseline.error, 'CAPABILITY_BLOCKER');
    return result(true);
  }

  const unknown = '/__badtest_nonexistent_route_xyz__';
  checkInput('unknown-route', unknown, await request(resolveRoute(unknown)), 'HTTP_5XX_ON_UNKNOWN_ROUTE');

  const json = 'application/json';
  const size = (mode === 'nuclear' ? 1024 : 256) * 1024;
  const payloads = [
    ['malformed-json', json, '{"unfinished":'],
    ['wrong-content-type', 'text/plain', '{"ok":true}'],
    ['oversized-body', json, '{"data":"' + 'a'.repeat(size - 11) + '"}'],
  ];
  for (const [index, target] of targets.entries()) {
    for (const [name, contentType, body] of payloads) {
      const outcome = await request(target, { method: 'POST', headers: { 'Content-Type': contentType }, body });
      checkInput(name, routes[index], outcome, 'HTTP_5XX_ON_BAD_INPUT');
    }
  }

  const burst = await Promise.all(Array.from({ length: 5 }, () => request(first)));
  const failures = burst.filter(outcome => outcome.error || outcome.status >= 500);
  checks.push({ name: 'concurrent-burst', passed: failures.length === 0,
    responses: burst.map(outcome => outcome.error ?? outcome.status) });
  if (failures.length) {
    add('HTTP_CONCURRENT_FAILURE', 'P1-Critical', 'BUG', 'HTTP 并发请求失败',
      failures.map(outcome => outcome.error ?? outcome.status).join(', '));
  }

  const health = await request(first);
  record('post-torture-health', health, !health.error);
  if (health.error) {
    add('HTTP_SERVER_CRASHED', 'P0-Blocker', 'BUG', '异常请求后本机 HTTP 服务无法访问', health.error);
  }
  return result();
}
