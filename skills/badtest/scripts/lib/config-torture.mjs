import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fatalSignals, runCase, stackTrace } from './fuzz-cli.mjs';
import { makeFinding } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const validConfig = '{"ok":true}';
const vectors = [
  ['empty-file', ''],
  ['truncated-json', '{"theme":"dark","items":[1,2'],
  ['wrong-type-root', '[]'],
  ['null-fields', '{"port":"not-a-number","enabled":null,"nested":null}'],
  ['bom-binary-garbage', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf, 0x00, 0xff]), Buffer.from('corrupt')])],
  ['readonly-config', validConfig],
];
const fatalExit = ['CLI_CRASH_SIGNAL', 'P0-Blocker', 'BUG', '配置测试触发致命信号崩溃'];
const hang = ['CLI_HANG_TIMEOUT', 'P1-Critical', 'FOOLPROOF', '配置测试超时挂死'];
const rawStack = ['FOOL_CONFIG_CRASH', 'P1-Critical', 'FOOLPROOF', '配置测试暴露未捕获异常堆栈'];

function resolveConfig(cwd, file) {
  const portable = typeof file === 'string' ? file.replace(/\\/g, '/') : '';
  const resolved = path.resolve(cwd, portable);
  const relative = path.relative(cwd, resolved);
  if (!relative || !portable || path.posix.isAbsolute(portable) || /^[a-z]:/i.test(portable) ||
      relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
    throw new Error('configFile 必须指向沙箱内的相对文件路径。');
  }
  if (process.platform === 'win32' && portable.split('/').some((part) => /:|[. ]$/.test(part) ||
      /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part))) {
    throw new Error('configFile 包含 Windows 保留的路径组件。');
  }
  return resolved;
}

export async function tortureConfig(cmd, baseArgs = [], opts = {}) {
  const { configFiles = ['config.json'], mode = 'standard', timeoutMs = 4000,
    forensicsDir = null, label = '', signal } = opts;
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const result = { target, mode, casesRun: 0, passed: 0, findings: [], forensics: [] };
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-cfg-'));
  try {
    const files = [...new Set(configFiles.map((file) => path.relative(root, resolveConfig(root, file))))];
    async function test(caseName, caseFiles, contents, count = 1) {
      if (signal?.aborted) return;
      const cwd = fs.mkdtempSync(path.join(root, 'case-'));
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
      for (const file of caseFiles) {
        const config = path.join(cwd, file);
        fs.mkdirSync(path.dirname(config), { recursive: true });
        fs.writeFileSync(config, contents);
      }
      let readOnlyFd;
      try {
        if (process.platform !== 'win32' && caseName === 'readonly-config') {
          readOnlyFd = fs.openSync(path.join(cwd, caseFiles[0]), 'r');
          fs.fchmodSync(readOnlyFd, 0o444);
        }
        result.casesRun++;
        const outcomes = await Promise.all(Array.from({ length: count }, (_, index) => runCase(command, baseArgs, {
          cwd, env, timeoutMs, signal, forensicsDir,
          name: 'cfg-' + caseName + (count > 1 ? '-' + (index + 1) : ''),
        })));
        let failed = false;
        const add = ([ruleId, severity, category, title], evidence, index) => {
          failed = true;
          result.findings.push(makeFinding({
            ruleId, severity, category, title, status: 'VERIFIED_FAIL', confidence: 'HIGH', os: [hostOs],
            file: target, evidence: [caseName, caseFiles.join(', '), '实例 ' + (index + 1), evidence].join(' · '),
            recommendation: '处理损坏的配置并验证原子保存与错误恢复',
          }));
        };
        for (const [index, outcome] of outcomes.entries()) {
          if (outcome.forensics) result.forensics.push(outcome.forensics);
          if (signal?.aborted) continue;
          if (outcome.timedOut) {
            const { artifactPath, pid, processTree } = outcome.forensics;
            add(hang, '超过 ' + timeoutMs + 'ms · ' + (artifactPath ??
              ('PID ' + pid + '，进程快照 ' + (processTree ? '已采集' : '为空'))), index);
          }
          if (fatalSignals.has(outcome.signal)) add(fatalExit, outcome.signal, index);
          if (stackTrace.test(outcome.stderr) || stackTrace.test(outcome.stdout) ||
              stackTrace.test(outcome.forensics?.lastStderr ?? '') || stackTrace.test(outcome.forensics?.lastStdout ?? '')) {
            add(rawStack, '检测到未捕获异常堆栈', index);
          }
          if (outcome.spawnError) {
            add(['CLI_SPAWN_FAILED', 'P2-Major', 'BUG', '配置测试进程启动失败'], outcome.spawnError, index);
          }
        }
        if (!failed && !signal?.aborted) result.passed++;
      } finally {
        if (process.platform !== 'win32' && readOnlyFd !== undefined) {
          try {
            fs.fchmodSync(readOnlyFd, 0o644);
          } finally {
            fs.closeSync(readOnlyFd);
          }
        }
      }
    }

    for (const file of files) {
      for (const [caseName, contents] of vectors) {
        if (process.platform === 'win32' && caseName === 'readonly-config') continue;
        await test(caseName, [file], contents);
      }
    }
    if (mode !== 'quick' && files.length) await test('concurrent-save', files, validConfig, 3);
    return result;
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
