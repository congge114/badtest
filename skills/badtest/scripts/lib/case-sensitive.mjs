import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { isRuleSuppressed, loadBadtestIgnore } from './fs-walk.mjs';
import { isRelativeCommand, parseVerifyCommand } from './preflight.mjs';
import { copiedPath, copySandboxSource, filesUnder, processTail } from './sandbox.mjs';
import { buildIsolatedEnv, commandExists, makeFinding, toPosix } from './utils.mjs';

// The name also appears in diagnostics on platforms where the tool is unavailable.
const imageTool = 'hdiutil'; // badtest-ignore: LINUX_MAC_ONLY_CMD

export async function runCaseSensitiveCheck(rootDir, recon, opts = {}) {
  const result = { supported: false, alreadyCaseSensitive: false, executed: false, passed: false,
    reason: null, checks: [], findings: [] };
  if (recon.host?.isCaseSensitiveFs === true) {
    return { ...result, supported: true, alreadyCaseSensitive: true, passed: true,
      reason: '宿主机文件系统已区分大小写' };
  }
  if (process.platform !== 'darwin') {
    return { ...result, reason: '当前系统不支持 ' + imageTool + ' 大小写敏感镜像' };
  }
  if (!commandExists(imageTool)) return { ...result, reason: '未找到 ' + imageTool };

  rootDir = path.resolve(rootDir);
  const ignoreCfg = loadBadtestIgnore(rootDir);
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-cs-'));
  const imagePath = path.join(tempDir, 'case-sensitive.sparseimage');
  const mount = path.join(tempDir, 'mnt');
  const copy = path.join(mount, 'repo');
  const timeout = opts.timeoutMs ?? 30000;
  const run = (command, args, cwd, env, timeoutMs = timeout) => spawnSync(command, args, {
    cwd, env, encoding: 'utf8', timeout: timeoutMs, killSignal: 'SIGKILL', maxBuffer: 8 * 1024 * 1024,
  });
  const imageCommand = (...args) => run(imageTool, args, tempDir, undefined, 30000);
  const record = (name, tested, file = null) => {
    const passed = tested.status === 0 && !tested.error;
    const check = { name: 'case-sensitive:' + name, passed };
    if (file) check.file = file;
    if (!passed) {
      check.reason = processTail(tested);
      const ruleId = 'CROSS_OS_CASE_SENSITIVE_FAIL';
      if (!isRuleSuppressed(ignoreCfg, ruleId, file)) {
        const title = '大小写敏感文件系统上的检查失败';
        result.findings.push(makeFinding({
          ruleId, severity: 'P0-Blocker', category: 'CROSS_OS', status: 'VERIFIED_FAIL', confidence: 'HIGH',
          title, file, line: null, os: ['linux'], evidence: check.reason, rootCause: title,
          repro: 'badtest sandbox . --case-sensitive', recommendation: '检查文件路径、导入与磁盘上的文件名大小写是否一致',
        }));
      }
    }
    result.checks.push(check);
  };

  try {
    try {
      fs.mkdirSync(mount);
      const created = imageCommand('create', '-size', '256m', '-type', 'SPARSE',
        '-fs', 'Case-sensitive APFS', '-volname', path.basename(tempDir), imagePath);
      if (created.status !== 0 || created.error) throw new Error(processTail(created));
      const attached = imageCommand('attach', '-nobrowse', '-mountpoint', mount, imagePath);
      if (attached.status !== 0 || attached.error) throw new Error(processTail(attached));
    } catch (error) {
      result.reason = imageTool + ' 挂载受限: ' + error.message;
      return result;
    }

    result.supported = true;
    result.executed = true;
    try {
      copySandboxSource(rootDir, copy, ignoreCfg);
    } catch (error) {
      record('copy', { error, stderr: error.message });
      return result;
    }
    const env = buildIsolatedEnv(tempDir, opts.allowEnv);
    const { bins = [], pythonTests = [] } = recon.entrypoints ?? {};
    for (const file of new Set(bins)) {
      const absolute = copiedPath(copy, file);
      if (absolute && /\.[cm]?js$/i.test(file)) {
        record('node --check', run(process.execPath, ['--check', absolute], copy, env), file);
      }
    }
    const { pythonBin, hasPytest, pytestCmd } = recon.tooling ?? {};
    if (pythonBin) {
      const files = filesUnder(copy).filter(file => file.endsWith('.py'));
      for (let index = 0; index < files.length; index += 100) {
        const args = files.slice(index, index + 100).map(file => toPosix(path.relative(copy, file)));
        record('py_compile', run(pythonBin, ['-m', 'py_compile', '--', ...args], copy, env));
      }
    }
    if (!opts.noExec) {
      const verifyCmd = opts.verifyCmd ?? recon.projectConfig?.data?.testCmd;
      const [binary, ...args] = parseVerifyCommand(verifyCmd);
      const [pytestBin, ...pytestArgs] = Array.isArray(pytestCmd) ? pytestCmd :
        hasPytest && pythonBin ? [pythonBin, '-m', 'pytest'] : [];
      if (verifyCmd != null) {
        const command = binary && isRelativeCommand(binary) ? copiedPath(copy, binary) : binary;
        record('verifyCmd', command ? run(command, args, copy, env) : { error: { code: 'ENOENT' } });
      } else if (pythonTests.length && pytestBin) {
        record('pytest', run(pytestBin, [...pytestArgs, '-q', '--basetemp', path.join(tempDir, 'pytest-tmp')], copy, env));
      }
    }
    result.passed = result.checks.every(check => check.passed);
    return result;
  } finally {
    try {
      imageCommand('detach', '-force', mount);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }
}
