import fs from 'node:fs';
import path from 'node:path';
import { commandExists, maskSecret, runCmdSync } from './utils.mjs';

const secretTokenRe = new RegExp('\\b(?:(?:AK' + 'IA|AS' + 'IA)[A-Z0-9]{16}|(?:gh' + 'p|gh' + 'o|gh' + 'u|gh' + 's|gh' + 'r)_[A-Za-z0-9]{30,}|sk' + '-(?:proj-)?[A-Za-z0-9_-]{24,}|AI' + 'za[0-9A-Za-z_-]{35}|xox' + '[abprs]-[A-Za-z0-9-]{12,})\\b', 'g');
export const sanitizeOutput = (text) => String(text ?? '').replace(secretTokenRe, (value) => maskSecret(value));
const secretAssignment = /(--[\w-]*(?:token|api[-_]?key|password|passwd|secret|credential)\s+|\b[\w-]*(?:token|api[-_]?key|password|passwd|secret|credential)(?:=|:\s*))("[^"]*"|'[^']*'|\S+)/gi;
const sanitizeDiagnostics = (text) => sanitizeOutput(text)
  .replace(secretAssignment, (_match, key, value) => key + maskSecret(value));

export function captureHangForensics(pid, opts = {}) {
  const result = {
    capturedAt: new Date().toISOString(), pid, platform: process.platform,
    processTree: '', openPorts: '', stackSummary: '', lastStdout: '', lastStderr: '',
    actionLog: [], artifactPath: null,
  };
  const probe = (cmd, args, timeout = 1500) => runCmdSync(cmd, args, {
    timeout, shell: false, killSignal: 'SIGKILL',
  }).stdout ?? '';
  try {
    result.lastStdout = sanitizeDiagnostics(opts.lastStdout).slice(-4096);
    result.lastStderr = sanitizeDiagnostics(opts.lastStderr).slice(-4096);
    result.actionLog = (opts.actionLog ?? []).map(sanitizeOutput);
    if (Number.isSafeInteger(pid) && pid > 0) {
      const id = String(pid);
      if (process.platform === 'win32') {
        result.processTree = sanitizeDiagnostics(probe('tasklist', ['/FI', 'PID eq ' + id, '/V']));
        result.openPorts = probe('netstat', ['-ano']).split(/\r?\n/)
          .filter((line) => line.trim().split(/\s+/).at(-1) === id).join('\n');
      } else {
        const tree = probe('ps', ['-o', 'pid,ppid,stat,command', '-ax']).split(/\r?\n/);
        result.processTree = sanitizeDiagnostics(tree.filter((line, index) => {
          const [processId, parentId] = line.trim().split(/\s+/, 2);
          return index === 0 || processId === id || parentId === id;
        }).join('\n'));
        if (commandExists('lsof')) {
          result.openPorts = probe('lsof', ['-nP', '-a', '-p', id, '-iTCP', '-sTCP:LISTEN']);
        }
        if (process.platform === 'darwin' && opts.captureSample && commandExists('sample')) {
          result.stackSummary = sanitizeOutput(probe('sample', [id, '1', '-mayDie'], 2500)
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
        .map(([key, value]) => key + '\n' + (Array.isArray(value) ? value.join('\n') : value));
      fs.writeFileSync(file, details.join('\n\n') + '\n', { mode: 0o600, flag: 'wx' });
      result.artifactPath = file;
    }
  } catch {
    result.actionLog.push('诊断文件写入失败');
  }
  return result;
}
