import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { getEvilCorpus } from './evil-corpus.mjs';
import { makeFinding, maskSecret } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const fatalSignals = new Set(['SIGSEGV', 'SIGABRT', 'SIGBUS', 'SIGILL']);
const stackTrace = /^\s+at\s+(?:\S+ |\()?\S+:\d+:\d+\)?|Traceback \(most recent call last\)/m;
const semver = /\b\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?\b/;
const secretTokenRe = new RegExp('\\b(?:(?:AK' + 'IA|AS' + 'IA)[A-Z0-9]{16}|(?:gh' + 'p|gh' + 'o|gh' + 'u|gh' + 's|gh' + 'r)_[A-Za-z0-9]{30,}|sk' + '-(?:proj-)?[A-Za-z0-9_-]{24,}|AI' + 'za[0-9A-Za-z_-]{35}|xox' + '[abprs]-[A-Za-z0-9-]{12,})\\b', 'g');
const sanitizeOutput = (text) => String(text ?? '').replace(secretTokenRe, (m) => maskSecret(m));
const secretFlag = /^--?(?:token|api[-_]?key|password|passwd|pwd|secret|auth|bearer|credential|key)(?:=|$)/i;

function formatRepro(cmd, args) {
  let redactNext = false;
  const shownArgs = args.map((arg) => {
    if (secretFlag.test(arg)) {
      const equals = arg.indexOf('=');
      redactNext = equals === -1;
      return redactNext ? arg : arg.slice(0, equals + 1) + '<REDACTED>';
    }
    if (redactNext) {
      redactNext = false;
      return '<REDACTED>';
    }
    const safe = sanitizeOutput(arg);
    return JSON.stringify(safe.length > 60 ? safe.slice(0, 60) + '…' : safe);
  });
  return sanitizeOutput([path.basename(cmd), ...shownArgs].join(' '));
}

function runCase(cmd, args, { cwd, env, timeoutMs, input = '', interrupt = false, signal: abortSignal }) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { cwd, env, shell: false, windowsHide: true });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let interrupted = false;
    let spawnError;
    const stop = () => {
      child.kill('SIGKILL');
      child.stdout.destroy();
      child.stderr.destroy();
    };
    const timeout = setTimeout(() => {
      timedOut = true;
      stop();
    }, timeoutMs);
    abortSignal?.addEventListener('abort', stop, { once: true });
    const signalTimer = interrupt && setTimeout(() => {
      interrupted = child.kill('SIGINT');
    }, Math.min(100, Math.floor(timeoutMs / 2)));
    child.stdout.setEncoding('utf8').on('data', (data) => {
      stdout += data.slice(0, Math.max(0, 65536 - stdout.length));
    });
    child.stderr.setEncoding('utf8').on('data', (data) => {
      stderr += data.slice(0, Math.max(0, 65536 - stderr.length));
    });
    child.on('error', (error) => { spawnError = error.code || 'SPAWN_ERROR'; });
    child.stdin.on('error', () => { /* A process can exit before reading stdin. */ });
    child.on('close', (code, signal) => {
      clearTimeout(timeout);
      if (signalTimer) clearTimeout(signalTimer);
      abortSignal?.removeEventListener('abort', stop);
      resolve({ code, signal, timedOut, interrupted, stdout, stderr, spawnError });
    });
    child.stdin.end(input);
  });
}

export async function fuzzCli(cmd, baseArgs = [], opts = {}) {
  const { mode = 'standard', timeoutMs = 4000, expectedVersion = null, label = '', signal } = opts;
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const findings = [];
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(command)) {
    findings.push(makeFinding({
      ruleId: 'CLI_WIN_BATCH_UNSUPPORTED', severity: 'P2-Major', category: 'UX_ERROR',
      status: 'CAPABILITY_BLOCKER', os: [hostOs], file: target,
      title: 'Windows 批处理入口无法直接启动',
      recommendation: '通过 --cmd node 和 --args 指定 Node.js 入口文件',
    }));
    return { target, mode, casesRun: 0, passed: 0, findings, summary: { failed: 0 } };
  }
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-fuzz-'));
  let casesRun = 0;
  let passed = 0;
  let readOnly;

  try {
    const env = {};
    for (const name of ['PATH', 'Path', 'SystemRoot', 'PATHEXT', 'LANG', 'TERM', 'ComSpec']) {
      if (process.env[name] !== undefined) env[name] = process.env[name];
    }
    for (const [name, dir] of Object.entries({
      HOME: 'home', USERPROFILE: 'home', XDG_CONFIG_HOME: 'config', TMPDIR: 'tmp', TEMP: 'tmp', TMP: 'tmp',
    })) {
      env[name] = path.join(cwd, dir);
      fs.mkdirSync(env[name], { recursive: true });
    }

    async function test(name, args = [], settings = {}) {
      if (signal?.aborted) return;
      casesRun++;
      const result = await runCase(command, [...baseArgs, ...args], { cwd, env, timeoutMs, signal, ...settings });
      if (signal?.aborted) return;
      let failed = false;
      const add = (ruleId, severity, category, title, evidence, recommendation) => {
        failed = true;
        findings.push(makeFinding({
          ruleId, severity, category, status: 'VERIFIED_FAIL', confidence: 'HIGH',
          os: [hostOs], title, file: target, line: null,
          evidence: sanitizeOutput(name + ' | ' + evidence).slice(0, 200),
          repro: formatRepro(cmd, [...baseArgs, ...args]),
          rootCause: title, recommendation,
        }));
      };
      if (result.spawnError) add('CLI_SPAWN_FAILED', 'P2-Major', 'BUG', 'CLI 进程启动失败', result.spawnError, '检查可执行文件路径、权限与运行时依赖');
      if (result.timedOut) add('CLI_HANG_TIMEOUT', 'P1-Critical', 'FOOLPROOF', 'CLI 在异常输入下超时挂死', `超过 ${timeoutMs}ms 未退出`, '检查非 TTY stdin 读取或死循环，确保输入结束即退出');
      if (fatalSignals.has(result.signal)) add('CLI_CRASH_SIGNAL', 'P0-Blocker', 'BUG', 'CLI 触发致命信号崩溃', result.signal, '排查原生扩展或内存/栈溢出问题');
      if (stackTrace.test(result.stderr) || stackTrace.test(result.stdout)) {
        add('CLI_RAW_STACKTRACE', 'P2-Major', 'UX_ERROR', 'CLI 向用户暴露原始异常堆栈', '检测到未捕获异常堆栈', '在顶层捕获预期错误并输出简洁可执行的中文/英文提示');
      }
      if (name === 'help' && (result.code !== 0 || !(result.stdout + result.stderr).trim())) {
        add('CLI_HELP_BROKEN', 'P2-Major', 'UX_ERROR', '--help 输出异常', `退出码 ${result.code}`, '确保 --help 退出码为 0 且输出完整用法');
      }
      if (name === 'version' && expectedVersion !== null) {
        const actual = [result.stdout, result.stderr].join('\n').match(semver)?.[0];
        if (result.code !== 0 || !actual) {
          add('CLI_VERSION_BROKEN', 'P2-Major', 'UX_ERROR', '--version 输出异常', '退出码 ' + result.code + '，版本 ' + (actual ?? '缺失'),
            '确保 --version 退出码为 0 且输出语义化版本号');
        } else if (actual !== expectedVersion) {
          add('REL_VERSION_DRIFT', 'P1-Critical', 'PACKAGING', 'CLI --version 与清单版本不一致', `预期 ${expectedVersion}，实际 ${actual}`, '改为从 package.json 等单一来源动态读取版本号');
        }
      }
      if (name === 'unknown-flag' && !result.spawnError && !result.timedOut && !result.signal) {
        if (result.code === 0) add('FOOL_EXIT_ZERO_ON_ERROR', 'P1-Critical', 'FOOLPROOF', '传入未知选项却返回退出码 0', '未知选项退出码为 0', '拒绝未知选项并返回非零退出码（如 1）');
        if (!result.stderr.trim()) add('UX_ERROR_TO_STDOUT', 'P3-Minor', 'UX_ERROR', '错误信息未写入 stderr', 'stderr 为空', '将错误提示输出到 stderr 避免污染 stdout 管道');
      }
      if (name === 'interrupt' && result.interrupted && !result.timedOut &&
          result.signal !== 'SIGINT' && result.code !== 130 && result.code !== 0) {
        add('CLI_INTERRUPT_FAILED', 'P2-Major', 'FOOLPROOF', 'SIGINT 中断后退出状态异常', `code=${result.code} signal=${result.signal}`, '监听 SIGINT 清理资源并以 130 或默认信号退出');
      }
      if (!failed) passed++;
    }

    const corpus = getEvilCorpus(mode);
    for (const name of corpus.pathNames) fs.mkdirSync(path.join(cwd, name));
    await test('help', ['--help']);
    if (expectedVersion !== null) await test('version', ['--version']);
    for (const { name, value } of corpus.argv.slice(0, mode === 'quick' ? 6 : undefined)) {
      await test(name, [value]);
    }
    if (mode !== 'quick') {
      for (const { name, data } of corpus.stdin) await test('stdin-' + name, [], { input: data });
    }
    if (mode === 'nuclear') {
      const { HOME: isolatedHome, ...strippedEnv } = env;
      await test('stripped-env', ['--help'], { env: strippedEnv });
      const wideCwd = path.join(cwd, 'badtest 空格 测试');
      fs.mkdirSync(wideCwd);
      await test('unicode-cwd', ['--help'], { cwd: wideCwd });
      if (process.platform !== 'win32') {
        readOnly = path.join(cwd, 'read-only');
        fs.mkdirSync(readOnly);
        fs.chmodSync(readOnly, 0o555);
        await test('readonly-cwd', ['--help'], { cwd: readOnly });
      }
      await Promise.all(Array.from({ length: 4 }, (_, index) => test('parallel-' + index, ['--help'])));
      await test('interrupt', [], { interrupt: true, timeoutMs: Math.min(timeoutMs, 2000) });
    }
  } finally {
    if (process.platform !== 'win32' && readOnly) fs.chmodSync(readOnly, 0o755);
    fs.rmSync(cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
  return { target, mode, casesRun, passed, findings, summary: { failed: casesRun - passed } };
}
