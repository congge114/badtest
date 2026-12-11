import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createEvilFiles, getEvilCorpus } from './evil-corpus.mjs';
import { captureHangForensics, sanitizeOutput } from './forensics.mjs';
import { buildIsolatedEnv, makeFinding } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
export const fatalSignals = new Set(['SIGSEGV', 'SIGABRT', 'SIGBUS', 'SIGILL']);
export const stackTrace = /^\s+at\s+(?:\S+ |\()?\S+:\d+:\d+\)?|Traceback \(most recent call last\)/m;
const semver = /\b\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?\b/;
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

export function runCase(cmd, args, {
  cwd, env, timeoutMs, input = '', interrupt = false, signal: abortSignal, name, forensicsDir,
  captureSample = (process.platform === 'darwin'), killAfterMs,
}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const detached = process.platform !== 'win32';
    const child = spawn(cmd, args, { cwd, env, shell: false, windowsHide: true, detached });
    let stdout = '';
    let stderr = '';
    let lastStdout = '';
    let lastStderr = '';
    let timedOut = false;
    let interrupted = false;
    let killedMidRun = false;
    let spawnError;
    let forensics;
    const stop = () => {
      let killedTree = false;
      if (detached && child.pid) {
        try { killedTree = process.kill(-child.pid, 'SIGKILL'); } catch { /* The process group may have already exited. */ }
      }
      if (process.platform === 'win32' && child.pid) {
        killedTree = spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, timeout: 5000 }).status === 0;
      }
      const killedChild = child.kill('SIGKILL');
      child.stdout.destroy();
      child.stderr.destroy();
      return killedTree || killedChild;
    };
    const timeout = setTimeout(() => {
      timedOut = true;
      const actionLog = [
        ...(interrupted ? ['已发送 SIGINT'] : []),
        '超过 ' + timeoutMs + 'ms，采集诊断后发送 SIGKILL',
      ];
      forensics = captureHangForensics(child.pid, { forensicsDir, label: name, lastStdout, lastStderr, actionLog, captureSample });
      stop();
    }, timeoutMs);
    abortSignal?.addEventListener('abort', stop, { once: true });
    const signalTimer = interrupt && setTimeout(() => {
      interrupted = child.kill('SIGINT');
    }, Math.min(100, Math.floor(timeoutMs / 2)));
    const killTimer = killAfterMs === undefined ? null : setTimeout(() => {
      if (child.pid && child.exitCode === null && child.signalCode === null && !abortSignal?.aborted) {
        killedMidRun = stop();
      }
    }, killAfterMs);
    child.stdout.setEncoding('utf8').on('data', (data) => {
      stdout += data.slice(0, Math.max(0, 65536 - stdout.length));
      lastStdout = (lastStdout + data).slice(-4096);
    });
    child.stderr.setEncoding('utf8').on('data', (data) => {
      stderr += data.slice(0, Math.max(0, 65536 - stderr.length));
      lastStderr = (lastStderr + data).slice(-4096);
    });
    child.on('error', (error) => { spawnError = error.code || 'SPAWN_ERROR'; });
    child.stdin.on('error', () => { /* A process can exit before reading stdin. */ });
    child.on('close', (code, signal) => {
      clearTimeout(timeout);
      if (signalTimer) clearTimeout(signalTimer);
      clearTimeout(killTimer);
      abortSignal?.removeEventListener('abort', stop);
      resolve({ code, signal, timedOut, interrupted, killedMidRun, stdout, stderr, spawnError, forensics,
        durationMs: Date.now() - started });
    });
    child.stdin.end(input);
  });
}

export async function fuzzCli(cmd, baseArgs = [], opts = {}) {
  const { mode = 'standard', timeoutMs = 4000, expectedVersion = null, label = '', signal,
    repeat = 1, repeatArgs, forensicsDir = null, fuzzFiles = mode === 'nuclear',
    fuzzSubcommands = mode === 'nuclear' } = opts;
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const findings = [];
  const rounds = [];
  const forensics = [];
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(command)) {
    findings.push(makeFinding({
      ruleId: 'CLI_WIN_BATCH_UNSUPPORTED', severity: 'P2-Major', category: 'UX_ERROR',
      status: 'CAPABILITY_BLOCKER', os: [hostOs], file: target,
      title: 'Windows 批处理入口无法直接启动',
      recommendation: '通过 --cmd node 和 --args 指定 Node.js 入口文件',
    }));
    return { target, hostOs, mode, casesRun: 0, passed: 0, blocker: true, findings, rounds, forensics, summary: { failed: 0 } };
  }
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-fuzz-'));
  let casesRun = 0;
  let passed = 0;
  let executed = 0;
  let readOnly;

  try {
    const env = buildIsolatedEnv(cwd, opts.allowEnv);

    async function test(name, args = [], settings = {}) {
      if (signal?.aborted) return;
      casesRun++;
      const result = await runCase(command, [...baseArgs, ...args], {
        cwd, env, timeoutMs, signal, name, forensicsDir, ...settings,
      });
      if (!result.spawnError) executed++;
      if (result.forensics) forensics.push(result.forensics);
      if (signal?.aborted) return;
      let failed = false;
      const add = (ruleId, severity, category, title, evidence, recommendation, status = 'VERIFIED_FAIL') => {
        failed = true;
        findings.push(makeFinding({
          ruleId, severity, category, status, confidence: 'HIGH',
          os: [hostOs], title, file: target, line: null,
          evidence: sanitizeOutput(name + ' | ' + evidence).slice(0, 200),
          repro: formatRepro(cmd, [...baseArgs, ...args]),
          rootCause: title, recommendation,
        }));
      };
      if (result.spawnError) {
        const unavailable = ['ENOENT', 'EACCES'].includes(result.spawnError);
        add('CLI_SPAWN_FAILED', 'P2-Major', unavailable ? 'FOOLPROOF' : 'BUG', 'CLI 进程启动失败',
          result.spawnError, '检查可执行文件路径、权限与运行时依赖', unavailable ? 'CAPABILITY_BLOCKER' : 'VERIFIED_FAIL');
        return { result, failed };
      }
      if (result.timedOut) {
        const { artifactPath, pid, processTree } = result.forensics;
        const detail = artifactPath ?? ('PID ' + pid + '，进程快照 ' + (processTree ? '已采集' : '为空'));
        add('CLI_HANG_TIMEOUT', 'P1-Critical', 'FOOLPROOF', 'CLI 在异常输入下超时挂死',
          '超过 ' + timeoutMs + 'ms 未退出 · ' + detail, '检查非 TTY stdin 读取或死循环，确保输入结束即退出');
      }
      if (fatalSignals.has(result.signal)) add('CLI_CRASH_SIGNAL', 'P0-Blocker', 'BUG', 'CLI 触发致命信号崩溃', result.signal, '排查原生扩展或内存/栈溢出问题');
      if (result.signal && !result.timedOut && !fatalSignals.has(result.signal) &&
          !(name === 'interrupt' && result.signal === 'SIGINT')) {
        add('CLI_UNEXPECTED_SIGNAL', 'P1-Critical', 'FOOLPROOF', 'CLI 被意外信号终止', '意外信号 ' + result.signal, '检查信号来源并处理异常退出');
      }
      if (stackTrace.test(result.stderr) || stackTrace.test(result.stdout)) {
        add('CLI_RAW_STACKTRACE', 'P2-Major', 'UX_ERROR', 'CLI 向用户暴露原始异常堆栈', '检测到未捕获异常堆栈', '在顶层捕获预期错误并输出简洁可执行的中文/英文提示');
      }
      if ((name === 'help' || name.endsWith(':help')) &&
          (result.code !== 0 || !(result.stdout + result.stderr).trim())) {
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
      if ((name === 'unknown-flag' || name.endsWith(':unknown-flag')) &&
          !result.spawnError && !result.timedOut && !result.signal) {
        if (result.code === 0) add('FOOL_EXIT_ZERO_ON_ERROR', 'P1-Critical', 'FOOLPROOF', '传入未知选项却返回退出码 0', '未知选项退出码为 0', '拒绝未知选项并返回非零退出码（如 1）');
        if (!result.stderr.trim()) add('UX_ERROR_TO_STDOUT', 'P3-Minor', 'UX_ERROR', '错误信息未写入 stderr', 'stderr 为空', '将错误提示输出到 stderr 避免污染 stdout 管道');
      }
      if (name === 'interrupt' && result.interrupted && !result.timedOut &&
          result.signal !== 'SIGINT' && result.code !== 130 && result.code !== 0) {
        add('CLI_INTERRUPT_FAILED', 'P2-Major', 'FOOLPROOF', 'SIGINT 中断后退出状态异常', `code=${result.code} signal=${result.signal}`, '监听 SIGINT 清理资源并以 130 或默认信号退出');
      }
      if (name === 'repeat' && result.code !== 0) failed = true;
      if (!failed) passed++;
      return { result, failed };
    }

    const corpus = getEvilCorpus(mode);
    for (const name of corpus.pathNames) fs.mkdirSync(path.join(cwd, name));
    let helpOutput = '';
    if (repeat > 1) {
      const failures = [];
      const args = repeatArgs ?? (baseArgs.length ? [] : ['--help']);
      const caseName = args.length === 1 && args[0] === '--help' ? 'help' : 'repeat';
      for (let round = 1; round <= repeat; round++) {
        const check = await test(caseName, args);
        if (!check) break;
        const { code, signal, timedOut, durationMs, spawnError } = check.result;
        if (caseName === 'help' && check.result.stdout) helpOutput ||= check.result.stdout;
        rounds.push({ round, caseName, code, signal, timedOut, durationMs, spawnError });
        if (check.failed) failures.push({ spawnError,
          detail: '#' + round + ' code=' + code + ' signal=' + signal + ' timeout=' + timedOut });
      }
      if (rounds.length === repeat && failures.some(failure => !failure.spawnError)) {
        const allFailed = failures.length === repeat;
        findings.push(makeFinding({
          ruleId: allFailed ? 'CLI_REPEAT_FAILED' : 'CLI_FLAKY_FAILURE',
          severity: 'P1-Critical', category: 'BUG', status: 'VERIFIED_FAIL',
          confidence: 'HIGH', os: [hostOs], file: target,
          title: allFailed ? 'CLI 启动检查全部失败' : 'CLI 启动检查间歇性失败',
          evidence: allFailed ? `0/${repeat} 轮通过` : (repeat - failures.length) + '/' + repeat + ' 轮通过 · ' +
            failures.map(failure => failure.detail).join(' · '),
          repro: formatRepro(cmd, [...baseArgs, ...args]),
          recommendation: '检查启动依赖、共享状态与资源清理',
        }));
      }
    } else {
      const check = await test('help', ['--help']);
      helpOutput = check?.result.stdout ?? '';
    }
    if (expectedVersion !== null) await test('version', ['--version']);
    for (const { name, value } of corpus.argv.slice(0, mode === 'quick' ? 6 : undefined)) {
      await test(name, [value]);
    }
    if (mode !== 'quick') {
      for (const { name, data } of corpus.stdin) await test('stdin-' + name, [], { input: data });
    }
    const unavailable = executed === 0 && findings.length > 0 &&
      findings.every(finding => finding.status === 'CAPABILITY_BLOCKER');
    if (fuzzFiles && !unavailable && !signal?.aborted) {
      for (const item of createEvilFiles(cwd, mode)) await test('file:' + item.name, [item.path]);
    }
    if (fuzzSubcommands && helpOutput) {
      const headings = new Set(['usage', 'options', 'flags', 'commands', 'examples', 'arguments']);
      const candidates = new Set();
      for (const line of helpOutput.split(/\r?\n/)) {
        const sub = line.match(/^\s{2,4}([a-z][a-z0-9_-]{1,20})\s{2,}\S/)?.[1];
        if (sub && !headings.has(sub)) candidates.add(sub);
        if (candidates.size === 4) break;
      }
      for (const sub of candidates) {
        await test('subcmd:' + sub + ':help', [sub, '--help']);
        await test('subcmd:' + sub + ':unknown-flag', [sub, '--badtest-nonexistent-flag-xyz']);
      }
    }
    if (mode === 'nuclear') {
      const strippedEnv = buildIsolatedEnv(cwd);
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
  const blocker = executed === 0 && findings.some(finding => finding.status === 'CAPABILITY_BLOCKER') &&
    findings.every(finding => finding.status === 'CAPABILITY_BLOCKER');
  return { target, hostOs, mode, casesRun, passed, blocker, findings, rounds, forensics, summary: { failed: casesRun - passed } };
}
