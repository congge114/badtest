import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { loadBadtestIgnore, isRuleSuppressed } from './fs-walk.mjs';
import { isRelativeCommand, parseVerifyCommand } from './preflight.mjs';
import { buildIsolatedEnv, makeFinding, readJsonSafe, safeReadText, toPosix } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const excluded = new Set(['.git', 'node_modules', '.badtest-out', 'dist', 'build', 'coverage', '.venv', 'venv', 'target']);

export function copiedPath(root, relative) {
  if (typeof relative !== 'string' || !relative || path.isAbsolute(relative)) return null;
  const absolute = path.resolve(root, relative);
  const local = path.relative(root, absolute);
  if (!local || local === '..' || local.startsWith('..' + path.sep) || path.isAbsolute(local)) return null;
  return absolute;
}

export function filesUnder(root) {
  return fs.readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    const name = path.join(root, entry.name);
    if (entry.isDirectory()) return filesUnder(name);
    return entry.isFile() ? [name] : [];
  });
}

function isFile(file) {
  return file !== null && fs.statSync(file, { throwIfNoEntry: false })?.isFile();
}

export function processTail(runResult) {
  return [runResult.stdout, runResult.stderr].filter(Boolean).join('\n').trim().slice(-600) ||
    runResult.error?.code || '退出码 ' + runResult.status;
}

export function copySandboxSource(rootDir, copy, ignoreCfg = loadBadtestIgnore(rootDir)) {
  fs.cpSync(rootDir, copy, {
    recursive: true,
    filter(source) {
      if (source === rootDir) return true;
      const name = path.basename(source);
      if (excluded.has(name) || name.endsWith('.tgz')) return false;
      const stat = fs.lstatSync(source);
      const relative = toPosix(path.relative(rootDir, source));
      return !stat.isSymbolicLink() && !ignoreCfg.pathMatchers.some(match => match(relative, stat.isDirectory()));
    },
  });
}

function setTreeWritable(dir, writable) {
  if (writable) fs.chmodSync(dir, 0o755);
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const absolute = path.join(dir, entry.name);
    if (entry.isDirectory()) setTreeWritable(absolute, writable);
    else if (entry.isFile()) {
      const mode = fs.statSync(absolute).mode & 0o777;
      fs.chmodSync(absolute, writable ? (mode | 0o200) : (mode & ~0o222));
    }
  }
  if (!writable) fs.chmodSync(dir, 0o555);
}

function specReferences(source) {
  const literal = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`;
  const text = source.replace(new RegExp(`${literal}|#[^\\r\\n]*`, 'g'), match => match.startsWith('#') ? '' : match);
  const list = `((?:${literal}|[^\\]"'])*)`;
  const scripts = new RegExp(`\\bAnalysis\\s*\\(\\s*\\[${list}\\]`, 'g');
  const dataLists = new RegExp(`\\bdatas\\s*=\\s*\\[${list}\\]`, 'g');
  const sources = new RegExp(`\\(\\s*r?(${literal})\\s*,`, 'g');
  const refs = [];
  for (const [, entries] of text.matchAll(scripts)) {
    refs.push(...Array.from(entries.matchAll(new RegExp(literal, 'g')), ([ref]) => ref));
  }
  for (const [, entries] of text.matchAll(dataLists)) {
    refs.push(...Array.from(entries.matchAll(sources), ([, ref]) => ref));
  }
  return new Set(refs.map(ref => ref.slice(1, -1).replace(/\\([\\'"])/g, '$1')));
}

export async function runSandbox(rootDir, recon, opts = {}) {
  rootDir = path.resolve(rootDir);
  const ignoreCfg = loadBadtestIgnore(rootDir);
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-sandbox-'));
  const hostilePath = Boolean(opts.hostilePath || opts.mode === 'nuclear');
  const copy = path.join(tempDir, hostilePath ? 'badtest 空格 (测试)' : 'repo');
  const result = {
    hostOs, tempDir, tempDirCleaned: false, checks: [], findings: [],
    executedEntrypoints: [], skippedEntrypoints: [],
    container: { available: false, executed: false, reason: '未请求容器检查' },
    hostileEnv: { hostilePath, readonlySource: null, localeTz: [], caseSensitive: null },
  };
  const { testCmd, timeoutMs } = recon.projectConfig?.data ?? {};
  const configTimeout = Number.isInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= 2147483647 ? timeoutMs : undefined;
  const timeout = opts.timeoutMs ?? configTimeout ?? 30000;
  const binTargets = recon.entrypoints?.bins ?? [];
  const execute = entry => result.executedEntrypoints.push(entry);
  const skip = (entry, reason) => result.skippedEntrypoints.push({ entry, reason });
  const add = (ruleId, severity, category, title, file, evidence, repro, recommendation,
    status = 'VERIFIED_FAIL', os = [hostOs]) => {
    if (isRuleSuppressed(ignoreCfg, ruleId, file)) return;
    result.findings.push(makeFinding({
      ruleId, severity, category, status, confidence: 'HIGH',
      title, file, line: null, os, evidence, repro,
      rootCause: title, recommendation,
    }));
  };
  const isolatedEnv = buildIsolatedEnv(tempDir, opts.allowEnv);
  const run = (command, args, duration = timeout, env = isolatedEnv, workdir = copy) => spawnSync(command, args, {
    cwd: workdir, encoding: 'utf8', shell: false, windowsHide: true,
    timeout: duration, killSignal: 'SIGKILL', maxBuffer: 8 * 1024 * 1024, env,
  });

  let sourceLocked = false;
  try {
    copySandboxSource(rootDir, copy, ignoreCfg);

    const manifestPath = path.join(copy, 'package.json');
    const manifestRes = isFile(manifestPath) ? readJsonSafe(manifestPath) : null;
    const manifest = manifestRes?.ok && manifestRes.data && typeof manifestRes.data === 'object' ? manifestRes.data : null;
    const bins = typeof manifest?.bin === 'string' ? [manifest.bin] : Object.values(manifest?.bin ?? {});
    if (manifest && manifest.private !== true && recon.tooling?.hasNpm) {
      const npmCache = path.join(tempDir, 'npm-cache');
      const args = ['pack', '--dry-run', '--json', '--ignore-scripts'];
      const env = { ...isolatedEnv, npm_config_cache: npmCache };
      let packed;
      if (process.platform === 'win32') {
        packed = run(env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm.cmd ' + args.join(' ')], timeout, env);
      } else {
        packed = run('npm', args, timeout, env);
      }
      const repro = 'npm pack --dry-run --json --ignore-scripts';
      const check = { name: 'npm pack', passed: false };
      execute('npm pack');
      result.checks.push(check);
      if (packed.status === 0 && !packed.error) {
        try {
          const files = new Set(JSON.parse(packed.stdout)[0].files.map(({ path: file }) => toPosix(file)));
          const before = result.findings.length;
          const targets = new Set([...bins, manifest.main, manifest.types, manifest.typings]
            .filter((item) => typeof item === 'string'));
          function addExports(value) {
            if (typeof value === 'string' && value.startsWith('./') && !value.includes('*')) targets.add(value);
            if (value && typeof value === 'object') Object.values(value).forEach(addExports);
          }
          addExports(manifest.exports);
          for (const target of targets) {
            const targetPath = copiedPath(copy, target);
            if (!targetPath || !files.has(toPosix(path.relative(copy, targetPath)))) {
              add('PKG_MISSING_IN_TARBALL', 'P0-Blocker', 'PACKAGING', '发布压缩包缺少声明的入口文件',
                'package.json', '打包文件缺少入口 ' + target, repro, '将该入口路径加入 package.json 的 files 字段');
            }
          }
          for (const file of files) {
            const envTemplate = /\.(?:example|sample|template)(?:\.|$)/i.test(file);
            if (/(?:^|\/)\.env(?:\.|$)|\.(?:pem|key)$/i.test(file) && !envTemplate) {
              add('PKG_LEAKED_FILE', 'P0-Blocker', 'SECURITY', '发布压缩包泄露敏感文件',
                file, '打包文件包含敏感文件 ' + file, repro, '通过 package.json files 白名单或 .npmignore 排除敏感文件');
            } else if (path.posix.basename(file) === '.DS_Store') {
              add('PKG_LEAKED_FILE', 'P2-Major', 'PACKAGING', '发布压缩包包含系统垃圾文件',
                file, '打包文件包含 .DS_Store', repro, '清理 .DS_Store 并加入 .gitignore/.npmignore');
            }
          }
          check.passed = before === result.findings.length;
        } catch {
          check.reason = '无法解析 npm pack 输出';
        }
      } else {
        check.reason = packed.error?.code || 'npm pack 失败，退出码 ' + packed.status;
      }
      if (check.reason) {
        add('PKG_PACK_FAILED', 'P2-Major', 'PACKAGING', 'npm pack 检查失败', 'package.json',
          check.reason, repro, '检查 npm 环境与 package.json，并确保 npm pack 成功',
          packed.error ? 'CAPABILITY_BLOCKER' : 'VERIFIED_FAIL');
      }
    }

    const jsBins = [...new Set([...binTargets, ...bins]
      .filter((file) => typeof file === 'string' && /\.[cm]?js$/i.test(file) && copiedPath(copy, file))
      .map((file) => toPosix(path.relative(copy, copiedPath(copy, file)))))];
    for (const file of jsBins) {
      execute('node --check ' + file);
      const checked = run(process.execPath, ['--check', copiedPath(copy, file)]);
      result.checks.push({ name: 'node --check', file, passed: checked.status === 0 });
      if (checked.status !== 0) {
        add('BUG_SYNTAX_ERROR', 'P0-Blocker', 'BUG', 'Node 入口文件语法错误', file,
          (checked.stderr || checked.error?.code || '语法检查失败').trim().slice(0, 180),
          'node --check ' + JSON.stringify(file), '修复语法错误后重新检查');
      }
    }

    const files = filesUnder(copy);
    for (const file of [path.join(copy, 'plugin.json'), path.join(copy, '.claude-plugin', 'plugin.json')].filter(isFile)) {
      const relative = toPosix(path.relative(copy, file));
      const parsed = readJsonSafe(file);
      const plugin = parsed.ok ? parsed.data : null;
      const validJson = Boolean(plugin && typeof plugin === 'object' && !Array.isArray(plugin));
      const logo = validJson ? (plugin.logo ?? null) : null;
      const hasLogo = logo == null || (typeof logo === 'string' && isFile(copiedPath(copy, logo)));
      const hasSkill = files.some((entry) => path.basename(entry) === 'SKILL.md');
      const passed = Boolean(validJson && hasLogo && hasSkill);
      execute('plugin bundle ' + relative);
      result.checks.push({ name: 'plugin bundle', file: relative, passed });
      if (!passed) add('PLUGIN_SANDBOX_BROKEN', 'P0-Blocker', 'PACKAGING', '洁净室插件包结构不完整', relative,
        `validJson=${validJson} hasLogo=${hasLogo} hasSkill=${hasSkill}`, 'badtest sandbox .',
        '确保 plugin.json 合法、logo 存在且包含至少一个 SKILL.md');
    }

    if (process.platform !== 'win32') {
      for (const file of files.filter((item) => item.endsWith('.sh') || item.endsWith('.bash'))) {
        const descriptor = fs.openSync(file, 'r');
        const buffer = Buffer.alloc(256);
        let length;
        try {
          length = fs.readSync(descriptor, buffer);
        } finally {
          fs.closeSync(descriptor);
        }
        const shebang = buffer.toString('utf8', 0, length).split('\n', 1)[0].trimEnd();
        const shell = /^#!.*(?:\/|\s)bash(?:\s|$)/.test(shebang) ? 'bash'
          : /^#!\s*(?:\/bin\/sh|\/usr\/bin\/env\s+sh)(?:\s|$)/.test(shebang) ? 'sh'
          : file.endsWith('.bash') && !shebang.startsWith('#!') ? 'bash' : null;
        if (!shell) continue;
        const relative = toPosix(path.relative(copy, file));
        execute(shell + ' -n ' + relative);
        const checked = run(shell, ['-n', file]);
        result.checks.push({ name: shell + ' -n', file: relative, passed: checked.status === 0 });
        if (checked.status !== 0) {
          add('BUG_SHELL_SYNTAX', 'P0-Blocker', 'BUG', 'Shell 脚本语法错误', relative,
            (checked.stderr || checked.error?.code || 'Shell 语法检查失败').trim().slice(0, 180),
            shell + ' -n ' + JSON.stringify(relative), '修复 Shell 语法错误并确保与声明的解释器兼容');
        }
      }
    }

    const { pythonMains = [], pythonTests = [], pyinstallerSpecs = [], testCommands = [] } = recon.entrypoints ?? {};
    const { pythonBin, hasPytest, pytestCmd } = recon.tooling ?? {};
    const [pytestBin, ...pytestArgs] = Array.isArray(pytestCmd) ? pytestCmd :
      hasPytest && pythonBin ? [pythonBin, '-m', 'pytest'] : [];
    const skipExecution = opts.noExec ? '已指定 --no-exec' : opts.mode === 'quick' ? 'quick 模式跳过动态测试' : null;
    const verifyCmd = opts.verifyCmd ?? testCmd;
    let rerunTest;
    let baselinePassed = false;
    if (recon.languages?.includes('Python') || pythonMains.length || pythonTests.length) {
      const pyFiles = files.filter(file => file.endsWith('.py')).map(file => path.relative(copy, file));
      if (!pythonBin && pyFiles.length) skip('py_compile', '未找到 Python 解释器');
      if (pythonBin && pyFiles.length) {
        const check = { name: 'py_compile', passed: true, checked: 0, total: pyFiles.length, truncated: false };
        const targets = pyFiles.slice(0, 1000);
        for (let index = 0; index < targets.length; index += 100) {
          const chunk = targets.slice(index, index + 100);
          const compiled = run(pythonBin, ['-m', 'py_compile', '--', ...chunk], timeout, isolatedEnv);
          if (compiled.error || compiled.signal) {
            check.passed = false;
            check.reason ??= processTail(compiled);
            skip('py_compile', check.reason);
            add('PREFLIGHT_MISSING_RUNTIME', 'P2-Major', 'FOOLPROOF', 'Python 编译检查无法运行', null,
              check.reason, 'python -m py_compile <文件>', '检查 Python 环境与执行超时设置', 'CAPABILITY_BLOCKER');
            break;
          }
          check.checked += chunk.length;
          if (compiled.status !== 0) {
            check.passed = false;
            const reason = processTail(compiled);
            check.reason ??= reason;
            const file = /\bFile "([^"]+)"/.exec(compiled.stderr ?? '')?.[1];
            add('BUG_PYTHON_SYNTAX', 'P0-Blocker', 'BUG', 'Python 文件语法错误', file ? toPosix(file) : null,
              reason, 'python -m py_compile <文件>', '修复语法错误后重新检查');
          }
        }
        check.truncated = check.total > check.checked;
        if (check.truncated) skip('py_compile', `仅检查 ${check.checked}/${check.total} 个 Python 文件`);
        if (check.checked) execute('py_compile');
        else check.blocker = true;
        result.checks.push(check);
      }

      if (pythonTests.length) {
        if (skipExecution || !pytestBin) {
          skip('pytest', skipExecution ?? '未检测到 pytest 运行环境');
        } else {
          const pytestTimeout = opts.timeoutMs ?? Math.max(timeout, 120000);
          const runPytest = (env, tempName) => run(pytestBin,
            [...pytestArgs, '-q', '--basetemp', path.join(tempDir, tempName)], pytestTimeout, env);
          const tested = runPytest(isolatedEnv, 'pytest-tmp');
          const output = [tested.stdout, tested.stderr].join('\n');
          const isEmpty = tested.status === 5 || (tested.status !== 0 && /no tests ran|collected 0 items/i.test(output));
          const collectedMatch = /\bcollected\s+(\d+)\s+items?\b/i.exec(output);
          const summaryCounts = [...output.matchAll(/\b(\d+)\s+(?:passed|failed|errors?|skipped|xfailed|xpassed)\b/gi)];
          const collected = isEmpty ? 0 : collectedMatch ? Number(collectedMatch[1])
            : summaryCounts.length ? summaryCounts.reduce((sum, match) => sum + Number(match[1]), 0) : null;
          const check = { name: 'pytest', passed: tested.status === 0, exitCode: tested.status, collected };
          if (verifyCmd == null) {
            rerunTest = runPytest;
            baselinePassed = check.passed;
          }
          result.checks.push(check);
          if (!check.passed) {
            check.reason = processTail(tested);
            if (isEmpty) {
              check.blocker = true;
              check.empty = true;
              check.reason = `pytest 未收集到任何测试用例 (exit ${tested.status})`;
              skip('pytest', `未收集到任何测试用例（pytest exit ${tested.status}）`);
              add('TEST_SUITE_EMPTY', 'P2-Major', 'FOOLPROOF', 'pytest 未收集到任何测试用例', pythonTests[0],
                check.reason, 'python -m pytest -q', '检查 pytest 的用例命名和收集配置', 'CAPABILITY_BLOCKER');
            } else if (tested.error?.code === 'ETIMEDOUT') {
              check.blocker = true;
              add('TEST_SUITE_TIMEOUT', 'P1-Critical', 'FOOLPROOF', 'pytest 执行超时', pythonTests[0],
                `超过 ${pytestTimeout}ms 未完成`, 'badtest all . --timeout 180000',
                '通过 --timeout 增大测试超时或拆分耗时用例', 'CAPABILITY_BLOCKER');
            } else if (/ModuleNotFoundError:|ImportError:/.test(output)) {
              check.blocker = true;
              add('PREFLIGHT_MISSING_PY_DEP', 'P2-Major', 'FOOLPROOF', 'pytest 导入依赖失败', pythonTests[0],
                check.reason, 'python -m pytest -q', '安装缺少的 Python 依赖或启用项目虚拟环境', 'CAPABILITY_BLOCKER');
            } else {
              add('TEST_SUITE_FAILED', 'P0-Blocker', 'BUG', 'pytest 测试失败', pythonTests[0],
                check.reason, 'python -m pytest -q', '修复失败测试后重新运行');
            }
          }
          if (!check.blocker) execute('pytest');
        }
      }
    }

    for (const file of pyinstallerSpecs) {
      const spec = copiedPath(copy, file);
      if (isFile(spec)) {
        const check = { name: 'PyInstaller .spec', file, passed: true };
        result.checks.push(check);
        for (const ref of specReferences(safeReadText(spec).text)) {
          if (!ref || path.isAbsolute(ref) || path.win32.isAbsolute(ref) || fs.existsSync(path.resolve(rootDir, ref))) continue;
          check.passed = false;
          add('PKG_SPEC_MISSING_REF', 'P0-Blocker', 'PACKAGING', 'PyInstaller .spec 引用路径不存在', file,
            ref, 'badtest sandbox .', '修复 .spec 中的路径或补齐引用文件');
        }
      }
      skip(file, '未运行 PyInstaller 原生构建');
    }

    const [binary, ...args] = parseVerifyCommand(verifyCmd);
    if (verifyCmd != null) {
      const preflightBlocked = opts.preflight?.checks?.some(check => check.name === 'verify command' && !check.passed);
      if (skipExecution || preflightBlocked) {
        skip('verifyCmd', skipExecution ?? '预检未找到验证命令');
      } else {
        const command = binary && isRelativeCommand(binary) ? copiedPath(copy, binary) : binary;
        if (command) rerunTest = env => run(command, args, timeout, env);
        const verified = rerunTest?.(isolatedEnv) ?? { error: { code: 'ENOENT' } };
        const check = { name: 'verifyCmd', passed: verified.status === 0 };
        baselinePassed = check.passed;
        result.checks.push(check);
        if (verified.error?.code === 'ENOENT') {
          check.blocker = true;
          check.reason = '未找到验证命令';
          skip('verifyCmd', check.reason);
          add('PREFLIGHT_MISSING_TOOL', 'P2-Major', 'FOOLPROOF', '验证命令不可用', null,
            binary || check.reason, 'badtest sandbox . --verify-cmd <命令>', '安装工具或修正相对命令路径', 'CAPABILITY_BLOCKER');
        } else {
          execute('verifyCmd');
          if (!check.passed) {
            check.reason = processTail(verified);
            add('VERIFY_CMD_FAILED', 'P0-Blocker', 'BUG', '验证命令执行失败', null,
              check.reason, 'badtest sandbox . --verify-cmd <命令>', '检查命令输出并修复失败原因');
          }
        }
      }
    }

    if (opts.readonlySource) {
      if (process.platform === 'win32') {
        const reason = 'Windows 暂跳过只读源码树 chmod 校验';
        result.hostileEnv.readonlySource = { supported: false, executed: false, passed: false, reason };
        skip('readonly-source', reason);
      } else if (!skipExecution && rerunTest) {
        const name = 'readonly-source';
        let tested;
        try {
          sourceLocked = true;
          setTreeWritable(copy, false);
          tested = rerunTest(isolatedEnv, 'pytest-' + name);
        } finally {
          setTreeWritable(copy, true);
          sourceLocked = false;
        }
        const passed = tested.status === 0;
        result.hostileEnv.readonlySource = { supported: true, executed: true, passed };
        result.checks.push({ name, passed });
        if (!passed) add('SANDBOX_READONLY_WRITE_FAIL', 'P1-Critical', 'FOOLPROOF', '只读源码树中的验证命令失败',
          null, processTail(tested), 'badtest sandbox . --readonly-source',
          '将运行时缓存、日志和临时文件写入 TMPDIR/用户数据目录而非源码目录');
      }
    }

    if (opts.localeTz && !skipExecution && rerunTest && baselinePassed) {
      const profiles = [
        { name: 'C-UTC', env: { LANG: 'C', LC_ALL: 'C', TZ: 'UTC' } },
        { name: 'UTC+14', env: { TZ: 'Pacific/Kiritimati' } },
      ];
      for (const { name: profile, env } of profiles) {
        const tested = rerunTest({ ...isolatedEnv, ...env }, 'pytest-' + profile);
        const passed = tested.status === 0;
        const reason = passed ? null : processTail(tested);
        result.hostileEnv.localeTz.push({ profile, passed, reason });
        result.checks.push({ name: 'locale-tz:' + profile, passed });
        if (!passed) add('SANDBOX_LOCALE_TZ_FAIL', 'P1-Critical', 'CROSS_OS', '验证命令在指定区域设置或时区下失败',
          null, profile + ' ' + reason, 'badtest sandbox . --locale-tz',
          '使用显式区域设置和时区处理与环境相关的数据', 'VERIFIED_FAIL', ['macos', 'windows', 'linux']);
      }
    }

    if (opts.caseSensitive) {
      const { runCaseSensitiveCheck } = await import('./case-sensitive.mjs');
      const cs = await runCaseSensitiveCheck(rootDir, recon, { ...opts, timeoutMs: timeout });
      result.hostileEnv.caseSensitive = cs;
      result.findings.push(...cs.findings);
      result.checks.push(...cs.checks);
      if (!cs.executed && !cs.alreadyCaseSensitive) skip('case-sensitive', cs.reason);
    }
    const configuredEntrypoints = recon.projectConfig?.data?.entrypoints;
    const appEntrypoints = Array.isArray(configuredEntrypoints) ? configuredEntrypoints.filter(entry => typeof entry === 'string') : [];
    for (const file of new Set([...pythonMains, ...appEntrypoints])) {
      if (!result.skippedEntrypoints.some(({ entry }) => entry === file)) skip(file, '未直接启动应用入口');
    }
    const verifiedTests = result.executedEntrypoints.includes('verifyCmd');
    const selectors = [];
    if (verifiedTests && binary === 'npm' && (args.includes('test') || args.includes('t'))) {
      for (const [index, arg] of args.entries()) {
        const match = /^(--prefix|--workspace|-w)(?:=(.+))?$/.exec(arg);
        if (match) selectors.push({ flag: match[1], value: match[2] ?? args[index + 1] });
      }
    }
    for (const { id, label, cmd, args: inferredArgs, cwd, source } of testCommands) {
      if (id === 'config' || id === 'pytest') continue;
      if (cwd && cwd !== '.') {
        const manifest = selectors.some(({ flag }) => flag !== '--prefix')
          ? readJsonSafe(path.resolve(copy, source)).data : null;
        if (!selectors.some(({ flag, value }) => value && (path.resolve(copy, value) === path.resolve(copy, cwd) ||
            (flag !== '--prefix' && value === manifest?.name)))) {
          skip(label, '未在沙盒自动运行工作区子包测试');
        }
        continue;
      }
      if (verifiedTests && binary === cmd &&
        JSON.stringify(args) === JSON.stringify(inferredArgs)) continue;
      skip(label, '未运行推断的测试命令');
    }

    if (opts.useContainer || opts.mode === 'nuclear') {
      const engine = recon.tooling?.containerEngine;
      const command = engine === 'orbstack' ? 'docker' : engine;
      result.container.reason = '未发现容器引擎';
      if (command) {
        const info = run(command, ['info'], 5000, isolatedEnv, os.tmpdir());
        result.container.reason = '容器服务不可用';
        if (info.status === 0) {
          const images = opts.mode === 'nuclear' ? ['node:22-slim', 'node:22-alpine'] : ['node:22-slim'];
          const containerChecks = images.map((image) => {
            const args = ['run', '--rm', '--network=none', '-v', copy + ':/workspace:ro', '-w', '/workspace', image];
            const targets = jsBins.length ? jsBins : [null];
            const runs = targets.map((file) => run(command, [...args, 'node',
              ...(file === null ? ['--version'] : ['--check', './' + toPosix(path.normalize(file))])]));
            return { image, passed: runs.every(({ status }) => status === 0), behavioral: false };
          });
          result.container = { available: true, executed: true, checks: containerChecks };
        }
      }
    }
  } finally {
    if (sourceLocked) setTreeWritable(copy, true);
    if (!opts.keepSandbox) {
      try {
        fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
        result.tempDirCleaned = true;
      } catch {
        result.tempDirCleaned = false;
      }
    }
  }
  return result;
}
