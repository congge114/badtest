import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fatalSignals, runCase } from './fuzz-cli.mjs';
import { makeFinding } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';

export async function runLifecycle(cmd, baseArgs = [], opts = {}) {
  const {
    repeat = 5, mode = 'standard', timeoutMs = 6000, forensicsDir = null,
    captureSample = (process.platform === 'darwin'), label = '', signal,
  } = opts;
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const safeLabel = target.replace(/[^a-z0-9_-]+/gi, '-').slice(0, 80) || 'cli';
  const rounds = [];
  const findings = [];
  const forensics = [];
  let failed = 0;
  const add = (ruleId, severity, category, title, evidence, capture) => {
    const finding = makeFinding({
      ruleId, severity, category, title, evidence, status: 'VERIFIED_FAIL',
      confidence: 'HIGH', os: [hostOs], file: target,
    });
    findings.push(capture ? { ...finding, forensics: capture } : finding);
  };

  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-life-'));
  try {
    const env = {};
    for (const name of ['PATH', 'Path', 'SystemRoot', 'PATHEXT', 'LANG', 'TERM', 'ComSpec']) {
      if (process.env[name] !== undefined) env[name] = process.env[name];
    }
    for (const [name, dir] of Object.entries({
      HOME: 'home', USERPROFILE: 'home', XDG_CONFIG_HOME: 'config',
      APPDATA: 'appdata', LOCALAPPDATA: 'localappdata', TMPDIR: 'tmp', TEMP: 'tmp', TMP: 'tmp',
    })) {
      env[name] = path.join(cwd, dir);
      fs.mkdirSync(env[name], { recursive: true });
    }

    for (let round = 1; round <= repeat && !signal?.aborted; round++) {
      const outcome = await runCase(command, baseArgs, {
        cwd, env: { ...env, BADTEST_ROUND: String(round), BADTEST_TOTAL_ROUNDS: String(repeat) },
        timeoutMs, signal, forensicsDir, captureSample, name: 'lifecycle-' + safeLabel + '-' + round,
      });
      const { code, signal: exitSignal, timedOut, spawnError, durationMs, stdout, stderr, forensics: capture } = outcome;
      rounds.push({
        round, code, signal: exitSignal, timedOut, spawnError: spawnError ?? null, durationMs,
        stdoutTail: stdout.slice(-512), stderrTail: stderr.slice(-512), forensicsPath: capture?.artifactPath ?? null,
      });
      if (capture) forensics.push(capture);
      if (timedOut || spawnError || exitSignal || code !== 0) failed++;
      if (signal?.aborted) break;
      if (timedOut) {
        add('LIFECYCLE_HANG', 'P1-Critical', 'FOOLPROOF', '生命周期运行超时',
          '第 ' + round + ' 轮超过 ' + timeoutMs + 'ms', capture);
      }
      if (fatalSignals.has(exitSignal)) {
        add('CLI_CRASH_SIGNAL', 'P0-Blocker', 'BUG', 'CLI 触发致命信号崩溃', '第 ' + round + ' 轮 · ' + exitSignal);
      } else if (exitSignal && !timedOut) {
        add('CLI_UNEXPECTED_SIGNAL', 'P1-Critical', 'FOOLPROOF', '生命周期进程被意外信号终止',
          '第 ' + round + ' 轮 · 意外信号 ' + exitSignal);
      }
    }
    if (!signal?.aborted && failed > 0) {
      const evidence = (rounds.length - failed) + '/' + repeat + ' 轮通过';
      if (failed === repeat) {
        add('LIFECYCLE_FAILED', 'P1-Critical', 'BUG', '生命周期运行全部失败', evidence);
      } else {
        add('CLI_FLAKY_FAILURE', 'P1-Critical', 'BUG', '生命周期运行间歇性失败', evidence);
      }
    }
    if (forensicsDir && failed > 0) {
      fs.mkdirSync(forensicsDir, { recursive: true });
      const file = path.join(forensicsDir, 'lifecycle-rounds-' + safeLabel + '.json');
      fs.writeFileSync(file, JSON.stringify(rounds, null, 2) + '\n');
    }
    return { target, hostOs, mode, repeat, casesRun: rounds.length, passed: rounds.length - failed, failed, findings, rounds, forensics };
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
