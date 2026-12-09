import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fatalSignals, runCase, stackTrace } from './fuzz-cli.mjs';
import { makeFinding } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const validConfig = '{"ok":true}';
const concurrentSeed = '{"badtest_seed":true,"writes":{}}';
const instanceIds = ['1', '2', '3'];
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
const concurrentFailure = ['FOOL_CONCURRENT_SAVE_FAIL', 'P1-Critical', 'FOOLPROOF', '并发保存进程返回非零退出码'];
const recoveryFailure = ['FOOL_CONFIG_RECOVERY_FAILED', 'P1-Critical', 'FOOLPROOF', '配置恢复进程返回非零退出码'];
const corruptedSave = ['FOOL_CONFIG_CORRUPTED_ON_SAVE', 'P0-Blocker', 'BUG', '并发保存后配置缺失、为空或不是有效 JSON'];
const lostUpdate = ['FOOL_CONFIG_LOST_UPDATE', 'P1-Critical', 'BUG', '并发保存后配置更新丢失'];

function inspectConfig(file, seed) {
  let info;
  let content;
  let parsed;
  let validJson = false;
  try {
    info = fs.lstatSync(file, { throwIfNoEntry: false });
    if (info?.isFile()) {
      content = fs.readFileSync(file, 'utf8');
      parsed = JSON.parse(content);
      validJson = true;
    }
  } catch {
    // A file that disappears, cannot be read, or fails parsing is invalid.
  }
  return {
    parsed, exists: Boolean(info), validJson, modified: content !== undefined && content !== seed.toString(),
    size: info?.size ?? 0,
  };
}

function seedConfig(file, baseline) {
  if (!baseline) return concurrentSeed;
  if (/\.json$/i.test(file)) {
    try {
      const data = JSON.parse(baseline.toString().replace(/^\uFEFF/, ''));
      if (data && typeof data === 'object' && !Array.isArray(data)) {
        return JSON.stringify({ ...data, badtest_seed: true, writes: {} });
      }
    } catch {
      // Preserve the baseline bytes if the source is not a JSON object.
    }
  }
  return baseline;
}

function missingInstanceIds(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const writes = parsed.writes && typeof parsed.writes === 'object' && !Array.isArray(parsed.writes)
    ? Object.keys(parsed.writes) : [];
  const markers = [...Object.keys(parsed).filter((key) => /^(?:badtest_)?instance_[123]$/.test(key)), ...writes];
  return markers.length ? instanceIds.filter((id) =>
    ![id, 'instance_' + id, 'badtest_instance_' + id].some((key) => markers.includes(key))) : [];
}

function resolveConfig(cwd, file) {
  const portable = typeof file === 'string' ? file.replace(/\\/g, '/') : '';
  const resolved = path.resolve(cwd, portable);
  const relative = path.relative(cwd, resolved);
  if (!relative || !portable || path.posix.isAbsolute(portable) || /^[a-z]:/i.test(portable) ||
      relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
    throw new Error('configFile 必须指向沙箱内的相对文件路径。');
  }
  if (process.platform === 'win32' && portable.split(path.posix.sep).some((part) => /:|[. ]$/.test(part) ||
      /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part))) {
    throw new Error('configFile 包含 Windows 保留的路径组件。');
  }
  return resolved;
}

export async function tortureConfig(cmd, baseArgs = [], opts = {}) {
  const { configFiles = ['config.json'], mode = 'standard', timeoutMs = 4000,
    forensicsDir = null, label = '', signal, sourceRoot = null, allowGracefulReject = false, expectWrite = false } = opts;
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const result = { target, hostOs, mode, casesRun: 0, passed: 0, findings: [], forensics: [], configIntegrity: [] };
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-cfg-'));
  try {
    const files = [...new Set(configFiles.map((file) => path.relative(root, resolveConfig(root, file))))];
    const baselines = new Map();
    const seeds = new Map();
    for (const file of files) {
      const source = sourceRoot && path.resolve(sourceRoot, file);
      const baseline = source && fs.existsSync(source) && fs.statSync(source, { throwIfNoEntry: false })?.isFile()
        ? fs.readFileSync(source) : null;
      if (baseline) baselines.set(file, baseline);
      seeds.set(file, seedConfig(file, baseline));
    }
    async function test(caseName, caseFiles, contentsByFile) {
      if (signal?.aborted) return;
      const concurrent = caseName === 'concurrent-save';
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
        fs.writeFileSync(config, contentsByFile.get(file));
      }
      let readOnlyFd;
      try {
        if (process.platform !== 'win32' && caseName === 'readonly-config') {
          readOnlyFd = fs.openSync(path.join(cwd, caseFiles[0]), 'r');
          fs.fchmodSync(readOnlyFd, 0o444);
        }
        result.casesRun++;
        const outcomes = await Promise.all((concurrent ? instanceIds : ['1']).map((id) => runCase(command, baseArgs, {
          cwd, env: concurrent ? { ...env, BADTEST_INSTANCE_ID: id, BADTEST_CONFIG_FILE: path.join(cwd, caseFiles[0]) } : env,
          timeoutMs, signal, forensicsDir, name: 'cfg-' + caseName + (concurrent ? '-' + id : ''),
        })));
        let failed = false;
        const add = ([ruleId, severity, category, title], evidence, subject,
          recommendation = '处理损坏的配置并验证原子保存与错误恢复') => {
          failed = true;
          result.findings.push(makeFinding({
            ruleId, severity, category, title, status: 'VERIFIED_FAIL', confidence: 'HIGH', os: [hostOs],
            file: target, evidence: [caseName, subject, evidence].join(' · '), recommendation,
          }));
        };
        for (const [index, outcome] of outcomes.entries()) {
          if (outcome.forensics) result.forensics.push(outcome.forensics);
          if (signal?.aborted) continue;
          const subject = caseFiles.join(', ') + ' · 实例 ' + (index + 1);
          if (outcome.timedOut) {
            const { artifactPath, pid, processTree } = outcome.forensics;
            add(hang, '超过 ' + timeoutMs + 'ms · ' + (artifactPath ??
              ('PID ' + pid + '，进程快照 ' + (processTree ? '已采集' : '为空'))), subject);
          }
          if (fatalSignals.has(outcome.signal)) add(fatalExit, outcome.signal, subject);
          else if (outcome.signal && !outcome.timedOut) {
            add(['CLI_UNEXPECTED_SIGNAL', 'P1-Critical', 'FOOLPROOF', '配置测试进程被意外信号终止'],
              '意外信号 ' + outcome.signal, subject);
          }
          const hasRawStack = stackTrace.test(outcome.stderr) || stackTrace.test(outcome.stdout) ||
            stackTrace.test(outcome.forensics?.lastStderr ?? '') || stackTrace.test(outcome.forensics?.lastStdout ?? '');
          if (hasRawStack) add(rawStack, '检测到未捕获异常堆栈', subject);
          if (outcome.spawnError) {
            add(['CLI_SPAWN_FAILED', 'P2-Major', 'BUG', '配置测试进程启动失败'], outcome.spawnError, subject);
          }
          const gracefulReject = allowGracefulReject === true && outcome.stderr.trim().length > 0 && !hasRawStack;
          if (!outcome.timedOut && !outcome.signal && !outcome.spawnError && outcome.code !== 0 &&
              (concurrent || caseName === 'baseline-valid' || !gracefulReject)) {
            add(concurrent ? concurrentFailure : recoveryFailure, '退出码 ' + outcome.code, subject);
          }
        }
        if (concurrent && !signal?.aborted) {
          for (const file of caseFiles.filter((item) => /\.json$/i.test(item))) {
            const { parsed, ...integrity } = inspectConfig(path.join(cwd, file), contentsByFile.get(file));
            result.configIntegrity.push({ file, ...integrity });
            if (!integrity.validJson) {
              add(corruptedSave, '无法读取有效 JSON', file, '加锁后写入临时文件，再通过重命名原子替换配置');
              continue;
            }
            const missing = missingInstanceIds(parsed);
            if (missing.length || (expectWrite && !integrity.modified)) {
              add(lostUpdate, missing.length ? '缺少实例 ' + missing.join(', ') : '配置内容与初始值相同', file);
            }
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
      if (baselines.has(file)) await test('baseline-valid', [file], baselines);
      for (const [caseName, contents] of vectors) {
        if (process.platform === 'win32' && caseName === 'readonly-config') continue;
        const input = caseName === 'readonly-config' && baselines.has(file) ? seeds.get(file) : contents;
        await test(caseName, [file], new Map([[file, input]]));
      }
    }
    if (mode !== 'quick' && files.length) await test('concurrent-save', files, seeds);
    return result;
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
