import fs from 'node:fs';
import path from 'node:path';
import { commandExists, maskSecret, runCmdSync } from './utils.mjs';

const secretTokenRe = new RegExp('\\b(?:(?:AK' + 'IA|AS' + 'IA)[A-Z0-9]{16}|(?:gh' + 'p|gh' + 'o|gh' + 'u|gh' + 's|gh' + 'r)_[A-Za-z0-9]{30,}|sk' + '-(?:proj-)?[A-Za-z0-9_-]{24,}|AI' + 'za[0-9A-Za-z_-]{35}|xox' + '[abprs]-[A-Za-z0-9-]{12,})\\b', 'g');
export const sanitizeOutput = (text) => String(text ?? '').replace(secretTokenRe, (value) => maskSecret(value));
const secretAssignment = /(--[\w-]*(?:token|api[-_]?key|password|passwd|secret|credential)\s+|\b[\w-]*(?:token|api[-_]?key|password|passwd|secret|credential)(?:=|:\s*))("[^"]*"|'[^']*'|\S+)/gi;
const sanitizeDiagnostics = (text) => sanitizeOutput(text)
  .replace(secretAssignment, (_match, key, value) => key + maskSecret(value));

function skippedProbe(command, reason, available = false) {
  return { command, available, ok: false, exitCode: null, signal: null, timedOut: false, error: null, reason };
}

function probeDetailed(cmd, args, timeout = 1500) {
  const command = [cmd, ...args].join(' ');
  const run = runCmdSync(cmd, args, { timeout, shell: false, killSignal: 'SIGKILL', windowsHide: true });
  const error = run.error ? sanitizeDiagnostics(run.error.code || run.error.message) : null;
  const available = error !== 'ENOENT' && error !== 'EACCES';
  const detail = sanitizeDiagnostics(run.stderr || run.stdout).trim().slice(0, 300);
  let reason = null;
  if (error === 'ENOENT') reason = '命令 ' + cmd + ' 不可用';
  else if (run.timedOut) reason = '命令执行超时（' + timeout + 'ms）';
  else if (!run.ok) reason = (error || run.signal || 'exit=' + run.status) + (detail ? ': ' + detail : '');
  else if (!run.stdout.trim()) reason = 'exit=0: ' + (detail || '命令未输出诊断信息');
  return { stdout: run.stdout, probe: {
    command, available, ok: run.ok, exitCode: run.status, signal: run.signal, timedOut: run.timedOut, error, reason,
  } };
}

export function captureHangForensics(pid, opts = {}) {
  const windows = process.platform === 'win32';
  const canSample = process.platform === 'darwin';
  const sampleCommand = 'sample ' + pid + ' 1 -mayDie';
  const result = {
    capturedAt: new Date().toISOString(), pid, platform: process.platform,
    processTree: '', openPorts: '', stackSummary: '', lastStdout: '', lastStderr: '',
    actionLog: [], artifactPath: null,
    probes: {
      processTree: skippedProbe(windows ? 'tasklist' : 'ps', '未采集进程列表'),
      openPorts: skippedProbe(windows ? 'netstat' : 'lsof', '未采集监听端口'),
      stack: skippedProbe(sampleCommand, !canSample ? '当前平台不支持 sample 堆栈采样' :
        !opts.captureSample ? 'captureSample 未启用' : '缺少有效的进程 PID', canSample && commandExists('sample')),
    },
  };
  const capture = (key, command, args, timeout) => {
    const { stdout, probe } = probeDetailed(command, args, timeout);
    result.probes[key] = probe;
    return stdout;
  };
  try {
    result.lastStdout = sanitizeDiagnostics(opts.lastStdout).slice(-4096);
    result.lastStderr = sanitizeDiagnostics(opts.lastStderr).slice(-4096);
    result.actionLog = (opts.actionLog ?? []).map(sanitizeOutput);
    if (Number.isSafeInteger(pid) && pid > 0) {
      const id = String(pid);
      if (windows) {
        result.processTree = sanitizeDiagnostics(capture('processTree', 'tasklist', ['/FI', 'PID eq ' + id, '/V']));
        result.openPorts = capture('openPorts', 'netstat', ['-ano']).split(/\r?\n/)
          .filter((line) => line.trim().split(/\s+/).at(-1) === id).join('\n');
      } else {
        const tree = capture('processTree', 'ps', ['-o', 'pid,ppid,stat,command', '-ax']).split(/\r?\n/);
        result.processTree = sanitizeDiagnostics(tree.filter((line, index) => {
          const [processId, parentId] = line.trim().split(/\s+/, 2);
          return index === 0 || processId === id || parentId === id;
        }).join('\n'));
        result.openPorts = capture('openPorts', 'lsof', ['-nP', '-a', '-p', id, '-iTCP', '-sTCP:LISTEN']);
        if (canSample && opts.captureSample) {
          result.stackSummary = sanitizeDiagnostics(capture('stack', 'sample', [id, '1', '-mayDie'], 2500)
            .split(/\r?\n/).filter((line) => line.trim()).slice(0, 40).join('\n'));
        }
      }
      if (!result.processTree.trim()) {
        result.actionLog.push('系统进程列表不可用');
        try {
          process.kill(pid, 0);
          result.processTree = 'PID ' + id + '（进程仍在运行）';
        } catch {
          result.processTree = 'PID ' + id + '（进程状态未知）';
        }
      }
    }
  } catch {
    result.actionLog.push('部分诊断信息采集失败');
  }
  try {
    if (opts.forensicsDir) {
      const label = (opts.label || 'hang').replace(/[^a-z0-9._-]/gi, '-').slice(0, 100);
      const file = path.resolve(opts.forensicsDir, 'forensics-' + label + '-' + pid + '.txt');
      fs.mkdirSync(opts.forensicsDir, { recursive: true });
      const details = Object.entries(result)
        .filter(([key]) => key !== 'artifactPath')
        .map(([key, value]) => key + '\n' + (key === 'probes' ? JSON.stringify(value, null, 2) :
          Array.isArray(value) ? value.join('\n') : value));
      fs.writeFileSync(file, details.join('\n\n') + '\n', { mode: 0o600, flag: 'wx' });
      result.artifactPath = file;
    }
  } catch {
    result.actionLog.push('诊断文件写入失败');
  }
  return result;
}
