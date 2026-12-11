import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fatalSignals, runCase, stackTrace } from './fuzz-cli.mjs';
import { buildIsolatedEnv, makeFinding } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';

export function scanDirStats(dir) {
  let totalBytes = 0;
  const lockFiles = [];
  const pending = [dir];
  while (pending.length) {
    const current = pending.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      if (['ENOENT', 'ENOTDIR', 'EACCES', 'EPERM'].includes(error.code)) continue;
      throw error;
    }
    for (const entry of entries) {
      const file = path.join(current, entry.name);
      if (entry.isDirectory()) pending.push(file);
      else if (entry.isFile()) {
        const info = fs.lstatSync(file, { throwIfNoEntry: false });
        if (!info?.isFile()) continue;
        totalBytes += info.size;
        if (/\.(?:lock|pid)$/i.test(entry.name)) lockFiles.push(path.relative(dir, file));
      }
    }
  }
  return { totalBytes, lockFiles: lockFiles.sort() };
}

export async function runLifecycle(cmd, baseArgs = [], opts = {}) {
  const {
    repeat = 5, mode = 'standard', timeoutMs = 6000, forensicsDir = null,
    captureSample = (process.platform === 'darwin'), label = '', signal, crashRecovery = mode === 'nuclear',
  } = opts;
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const safeLabel = target.replace(/[^a-z0-9_-]+/gi, '-').slice(0, 80) || 'cli';
  const rounds = [];
  const findings = [];
  const forensics = [];
  let failed = 0;
  let spawnErrors = 0;
  const add = (ruleId, severity, category, title, evidence, capture, status = 'VERIFIED_FAIL') => {
    const finding = makeFinding({
      ruleId, severity, category, title, evidence, status,
      confidence: 'HIGH', os: [hostOs], file: target,
    });
    findings.push(capture ? { ...finding, forensics: capture } : finding);
  };

  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-life-'));
  try {
    const env = buildIsolatedEnv(cwd, opts.allowEnv);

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
      if (spawnError) spawnErrors++;
      else if (timedOut || exitSignal || code !== 0) failed++;
      if (signal?.aborted) break;
      if (!timedOut && !spawnError && !exitSignal && code === 0) {
        const { totalBytes, lockFiles } = scanDirStats(cwd);
        Object.assign(rounds.at(-1), { diskBytes: totalBytes, staleLocks: lockFiles });
        if (lockFiles.length) {
          add('LIFECYCLE_STALE_LOCK', 'P2-Major', 'FOOLPROOF', '正常退出后仍存在锁文件',
            '第 ' + round + ' 轮 · ' + lockFiles.join(', '));
        }
      }
      if (spawnError) {
        add('LIFECYCLE_CMD_UNAVAILABLE', 'P2-Major', 'FOOLPROOF', '生命周期命令不可用',
          spawnError + ' · ' + command, null, 'CAPABILITY_BLOCKER');
        if (['ENOENT', 'EACCES'].includes(spawnError)) break;
        continue;
      }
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
    const diskSamples = rounds.filter(round => round.diskBytes !== undefined).map(round => round.diskBytes);
    const diskDelta = diskSamples.at(-1) - diskSamples[0];
    if (diskSamples.length >= 4 && diskDelta > 1024 * 1024 &&
        diskSamples.every((bytes, index) => index === 0 || bytes > diskSamples[index - 1])) {
      add('LIFECYCLE_DISK_LEAK', 'P2-Major', 'FOOLPROOF', '多轮运行后磁盘占用持续增长',
        diskSamples.length + ' 轮 · 增长 ' + diskDelta + ' 字节');
    }
    let recovery;
    if (crashRecovery && !signal?.aborted && spawnErrors === 0) {
      const recoveryEnv = { ...env, BADTEST_ROUND: String(repeat + 1), BADTEST_TOTAL_ROUNDS: String(repeat + 1) };
      const settings = { cwd, timeoutMs, signal, forensicsDir, captureSample };
      const probe = await runCase(command, baseArgs, {
        ...settings, env: { ...recoveryEnv, BADTEST_CRASH_PROBE: '1' }, name: 'lifecycle-crash-probe',
        killAfterMs: Math.min(120, Math.floor(timeoutMs / 4)),
      });
      if (!signal?.aborted) {
        const staleLocksBeforeRestart = scanDirStats(cwd).lockFiles;
        const restart = await runCase(command, baseArgs, {
          ...settings, env: recoveryEnv, name: 'lifecycle-crash-restart',
        });
        if (restart.forensics) forensics.push(restart.forensics);
        const { code, timedOut } = restart;
        const recovered = code === 0 && !timedOut && !restart.signal && !restart.spawnError &&
          !stackTrace.test(restart.stdout) && !stackTrace.test(restart.stderr);
        recovery = { executed: true, killedMidRun: probe.killedMidRun, staleLocksBeforeRestart, recovered, code, timedOut };
        if (!recovered && !signal?.aborted) {
          add('LIFECYCLE_CRASH_RECOVERY_FAIL', 'P1-Critical', 'FOOLPROOF', '强制终止后无法恢复启动',
            'code=' + code + ' timeout=' + timedOut + ' · ' + staleLocksBeforeRestart.join(', '));
        }
      }
    }
    const executed = rounds.length - spawnErrors;
    const passed = executed - failed;
    if (!signal?.aborted && failed > 0) {
      const evidence = passed + '/' + executed + ' 轮通过';
      if (!passed) {
        add('LIFECYCLE_FAILED', 'P1-Critical', 'BUG', '生命周期运行全部失败', evidence);
      } else {
        add('CLI_FLAKY_FAILURE', 'P1-Critical', 'BUG', '生命周期运行间歇性失败', evidence);
      }
    }
    if (forensicsDir && failed + spawnErrors > 0) {
      fs.mkdirSync(forensicsDir, { recursive: true });
      const file = path.join(forensicsDir, 'lifecycle-rounds-' + safeLabel + '.json');
      fs.writeFileSync(file, JSON.stringify(rounds, null, 2) + '\n');
    }
    return { target, hostOs, mode, repeat, casesRun: rounds.length, passed, failed: failed + spawnErrors, spawnErrors,
      blocker: spawnErrors > 0, findings, rounds, forensics, ...(recovery && { crashRecovery: recovery }) };
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
