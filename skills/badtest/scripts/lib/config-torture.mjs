import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fatalSignals, runCase, stackTrace } from './fuzz-cli.mjs';
import { scanDirStats } from './lifecycle.mjs';
import { buildIsolatedEnv, makeFinding } from './utils.mjs';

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
const corruptedCrash = ['FOOL_CONFIG_CORRUPTED_ON_CRASH', 'P0-Blocker', 'BUG', '强制终止后配置不是有效 JSON'];
const staleLockFailure = ['FOOL_STALE_LOCK_RECOVERY_FAIL', 'P1-Critical', 'FOOLPROOF', '强制终止后配置进程无法重启'];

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

function hasJsonPath(obj, template, id) {
  const parts = template.replaceAll('{id}', id).split('.');
  function matches(value, index) {
    if (index === parts.length) return true;
    const part = parts[index];
    const array = part.endsWith('[]');
    const key = array ? part.slice(0, -2) : part;
    if (value === null || typeof value !== 'object' || !Object.hasOwn(value, key)) return false;
    const child = value[key];
    if (!array) return matches(child, index + 1);
    return Array.isArray(child) && child.some(item => (item === id || item?.id === id) && matches(item, index + 1));
  }
  return matches(obj, 0);
}

function missingInstanceIds(parsed, baseline) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const writes = parsed.writes;
  const markers = Array.isArray(writes) ? writes.map(value => value?.id ?? value) :
    writes && typeof writes === 'object' ? Object.keys(writes) : [];
  const markerPattern = /^(?:badtest_)?instance_[123]$/;
  let baselineJson;
  try { baselineJson = JSON.parse(baseline.toString().replace(/^\uFEFF/, '')); } catch { /* No baseline JSON keys. */ }
  for (const key of Object.keys(parsed)) {
    if (markerPattern.test(key) || (instanceIds.includes(key) && !Object.hasOwn(baselineJson ?? {}, key))) markers.push(key);
  }
  const written = new Set(markers.map(String).filter(key => instanceIds.includes(key) || markerPattern.test(key))
    .map(key => key.at(-1)));
  return written.size ? instanceIds.filter(id => !written.has(id)) : null;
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
    forensicsDir = null, label = '', signal, sourceRoot = null, allowGracefulReject = false,
    expectWrite = false, expectWriteKeys: templates = [], crashTest = mode === 'nuclear' } = opts;
  const expectWriteKeys = [templates].flat().filter(key => typeof key === 'string' && key.includes('{id}'));
  const command = /[/\\]/.test(cmd) ? path.resolve(cmd) : cmd;
  const target = label || path.basename(cmd);
  const result = { target, hostOs, mode, casesRun: 0, passed: 0, findings: [], forensics: [], configIntegrity: [], uncovered: [] };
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
    let executed = false;
    async function test(caseName, caseFiles, contentsByFile) {
      if (signal?.aborted) return;
      const concurrent = caseName === 'concurrent-save';
      const cwd = fs.mkdtempSync(path.join(root, 'case-'));
      const env = buildIsolatedEnv(cwd, opts.allowEnv);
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
        let failed = false;
        const add = ([ruleId, severity, category, title], evidence, subject,
          recommendation = '处理损坏的配置并验证原子保存与错误恢复', status = 'VERIFIED_FAIL') => {
          failed = true;
          result.findings.push(makeFinding({
            ruleId, severity, category, title, status, confidence: 'HIGH', os: [hostOs],
            file: target, evidence: [caseName, subject, evidence].join(' · '), recommendation,
          }));
        };
        if (caseName === 'sigkill-mid-write') {
          const crashEnv = { ...env, BADTEST_CONFIG_FILE: path.join(cwd, caseFiles[0]) };
          const settings = { cwd, timeoutMs, signal, forensicsDir };
          await runCase(command, baseArgs, {
            ...settings, env: { ...crashEnv, BADTEST_CRASH_PROBE: '1' }, name: 'cfg-' + caseName,
            killAfterMs: Math.min(120, Math.floor(timeoutMs / 4)),
          });
          if (signal?.aborted) return;
          for (const file of caseFiles.filter(item => /\.json$/i.test(item))) {
            if (!inspectConfig(path.join(cwd, file), contentsByFile.get(file)).validJson) {
              add(corruptedCrash, '无法读取有效 JSON', file, '先写入临时文件，再通过重命名原子替换配置');
            }
          }
          const locks = scanDirStats(cwd).lockFiles;
          const restart = await runCase(command, baseArgs, {
            ...settings, env: crashEnv, name: 'cfg-restart-after-sigkill',
          });
          if (restart.forensics) result.forensics.push(restart.forensics);
          if (signal?.aborted) return;
          if (restart.code !== 0 || restart.timedOut || restart.signal || restart.spawnError ||
              stackTrace.test(restart.stdout) || stackTrace.test(restart.stderr)) {
            add(staleLockFailure, 'code=' + restart.code + ' timeout=' + restart.timedOut +
              ' signal=' + restart.signal + ' · 锁文件 ' + (locks.join(', ') || '无'), caseFiles.join(', '));
          }
          if (!failed) result.passed++;
          return;
        }
        const outcomes = await Promise.all((concurrent ? instanceIds : ['1']).map((id) => runCase(command, baseArgs, {
          cwd, env: concurrent ? { ...env, BADTEST_INSTANCE_ID: id, BADTEST_CONFIG_FILE: path.join(cwd, caseFiles[0]) } : env,
          timeoutMs, signal, forensicsDir, name: 'cfg-' + caseName + (concurrent ? '-' + id : ''),
        })));
        const caseExecuted = outcomes.some(outcome => !outcome.spawnError);
        executed ||= caseExecuted;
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
            const unavailable = ['ENOENT', 'EACCES'].includes(outcome.spawnError);
            if (unavailable && !executed) result.blocker = true;
            add(['CLI_SPAWN_FAILED', 'P2-Major', unavailable ? 'FOOLPROOF' : 'BUG', '配置测试进程启动失败'],
              outcome.spawnError, subject, '检查可执行文件路径、权限与运行时依赖',
              unavailable ? 'CAPABILITY_BLOCKER' : 'VERIFIED_FAIL');
          }
          const gracefulReject = allowGracefulReject === true && outcome.stderr.trim().length > 0 && !hasRawStack;
          if (!outcome.timedOut && !outcome.signal && !outcome.spawnError && outcome.code !== 0 &&
              (concurrent || caseName === 'baseline-valid' || !gracefulReject)) {
            add(concurrent ? concurrentFailure : recoveryFailure, '退出码 ' + outcome.code, subject);
          }
        }
        if (concurrent && caseExecuted && !signal?.aborted) {
          for (const file of caseFiles.filter((item) => /\.json$/i.test(item))) {
            const { parsed, ...integrity } = inspectConfig(path.join(cwd, file), contentsByFile.get(file));
            const item = { file, ...integrity, verificationLevel: 'integrity-only', missingInstances: [] };
            result.configIntegrity.push(item);
            if (!integrity.validJson) {
              add(corruptedSave, '无法读取有效 JSON', file, '加锁后写入临时文件，再通过重命名原子替换配置');
              continue;
            }
            const missing = expectWriteKeys.length
              ? instanceIds.filter(id => !expectWriteKeys.every(template => hasJsonPath(parsed, template, id)))
              : missingInstanceIds(parsed, contentsByFile.get(file));
            if (missing) {
              item.verificationLevel = 'per-instance';
              item.missingInstances = missing;
              if (missing.length) add(lostUpdate, '缺少实例 ' + missing.join(', '), file);
            } else if (expectWrite) {
              item.verificationLevel = 'modified-only';
              if (!integrity.modified) add(lostUpdate, '配置内容与初始值相同', file);
              else result.uncovered.push({ entry: 'config-torture:' + file + ':per-instance-write',
                reason: '并发保存仅验证到文件有变化，未核对全部并发实例写入（请配置 --expect-write-key）' });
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
        if (result.blocker) return result;
        if (process.platform === 'win32' && caseName === 'readonly-config') continue;
        const input = caseName === 'readonly-config' && baselines.has(file) ? seeds.get(file) : contents;
        await test(caseName, [file], new Map([[file, input]]));
      }
    }
    if (mode !== 'quick' && files.length) await test('concurrent-save', files, seeds);
    if (crashTest && !result.blocker && files.length && !signal?.aborted) await test('sigkill-mid-write', files, seeds);
    return result;
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
