import fs from 'node:fs';
import path from 'node:path';
import { commandExists, makeFinding } from './utils.mjs';

export function parseVerifyCommand(value) {
  if (Array.isArray(value)) return value.every(arg => typeof arg === 'string' && !arg.includes('\0')) ? value : [];
  if (typeof value !== 'string' || value.includes('\0')) return [];
  const args = [];
  let quote = '';
  let arg = '';
  let started = false;
  for (let index = 0; index < value.length; index++) {
    const char = value[index];
    const next = value[index + 1];
    if (char === '\\' && next && quote !== "'" && (next === quote || (!quote && /[\s'"]/.test(next)))) {
      arg += next;
      index++;
    } else if (char === quote) {
      quote = '';
    } else if (!quote && (char === "'" || char === '"')) {
      quote = char;
    } else if (!quote && /\s/.test(char)) {
      if (started) args.push(arg);
      arg = '';
      started = false;
      continue;
    } else {
      arg += char;
    }
    started = true;
  }
  if (quote) return [];
  if (started) args.push(arg);
  return args;
}

export function isRelativeCommand(command) {
  return !path.isAbsolute(command) && (command.includes('/') || (process.platform === 'win32' && command.includes('\\')));
}

export function runPreflight(rootDir, recon, opts = {}) {
  const checks = [];
  const findings = [];
  const check = (name, required, passed, detail) => checks.push({ name, required, passed: Boolean(passed), detail });
  const add = (ruleId, severity, category, title, evidence, recommendation, file = null, status = 'CAPABILITY_BLOCKER') => {
    findings.push(makeFinding({ ruleId, severity, category, title, evidence, recommendation,
      file, status, confidence: 'HIGH', repro: 'badtest preflight .', rootCause: title }));
  };

  check('node', true, Number(process.versions.node.split('.')[0]) >= 18, process.version);
  if (recon.projectConfig?.exists) {
    const { valid, error, validationErrors } = recon.projectConfig;
    check('project config', true, valid, error ?? '.badtest.json');
    if (!valid && validationErrors?.length) {
      add('CONFIG_INVALID_SCHEMA', 'P1-Critical', 'PACKAGING', '项目配置字段无效',
        validationErrors.join('; '), '修复 .badtest.json 中列出的字段', '.badtest.json', 'STATIC_DEFECT');
    } else if (!valid) add('CONFIG_INVALID_JSON', 'P1-Critical', 'PACKAGING', '项目配置 JSON 无效',
      error, '修复 .badtest.json 的 JSON 格式', '.badtest.json', 'STATIC_DEFECT');
  }

  const { pythonTests = [], pythonMains = [], pytestConfig = [], pyinstallerSpecs = [] } = recon.entrypoints ?? {};
  const { pythonBin, hasPytest, hasPyinstaller } = recon.tooling ?? {};
  if (pythonTests.length || pythonMains.length) {
    check('python', true, pythonBin, pythonBin ?? '未找到 Python 解释器');
    if (!pythonBin) add('PREFLIGHT_MISSING_RUNTIME', 'P2-Major', 'FOOLPROOF', '缺少 Python 运行环境',
      '检测到 Python 入口或测试', '安装 Python 或启用项目虚拟环境');
  }
  if (pytestConfig.length || pythonTests.some(file => path.basename(file) === 'pytest.ini')) {
    check('pytest', true, hasPytest, hasPytest ? 'pytest 可用' : '未检测到 pytest 运行环境');
    if (!hasPytest) add('PREFLIGHT_MISSING_PYTEST', 'P2-Major', 'FOOLPROOF', '缺少 pytest',
      '检测到 pytest 配置', '安装 pytest 或启用已安装 pytest 的 .venv');
  }
  if (pyinstallerSpecs.length) {
    check('pyinstaller', false, hasPyinstaller, hasPyinstaller ? 'PyInstaller 可用' : '未找到 PyInstaller');
    if (!hasPyinstaller) add('PREFLIGHT_MISSING_PYINSTALLER', 'P3-Minor', 'PACKAGING', '缺少 PyInstaller',
      '检测到 PyInstaller .spec 文件', '安装 PyInstaller 后运行原生构建验证');
  }

  const verifyCmd = opts.verifyCmd ?? recon.projectConfig?.data?.testCmd;
  if (verifyCmd != null) {
    const [binary] = parseVerifyCommand(verifyCmd);
    let passed = false;
    if (binary) {
      try {
        passed = isRelativeCommand(binary) || path.isAbsolute(binary)
          ? Boolean(fs.statSync(path.resolve(rootDir, binary), { throwIfNoEntry: false })?.isFile())
          : commandExists(binary);
      } catch {
        // A path that cannot be inspected is unavailable to the verifier.
      }
    }
    check('verify command', true, passed, binary || '验证命令格式无效');
    if (!passed) add('PREFLIGHT_MISSING_TOOL', 'P2-Major', 'FOOLPROOF', '验证命令不可用',
      binary || '未解析到可执行命令', '安装命令所需工具或修正验证命令');
  }
  return { ok: checks.every(({ required, passed }) => !required || passed), checks, findings };
}
