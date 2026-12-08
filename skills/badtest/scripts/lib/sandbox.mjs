import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { makeFinding, readJsonSafe, toPosix } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const excluded = new Set(['.git', 'node_modules', '.badtest-out', 'dist', 'build', 'coverage', '.venv', 'target']);

function copiedPath(root, relative) {
  if (typeof relative !== 'string' || !relative || path.isAbsolute(relative)) return null;
  const absolute = path.resolve(root, relative);
  const local = path.relative(root, absolute);
  if (!local || local === '..' || local.startsWith('..' + path.sep) || path.isAbsolute(local)) return null;
  return absolute;
}

function filesUnder(root) {
  return fs.readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    const name = path.join(root, entry.name);
    if (entry.isDirectory()) return filesUnder(name);
    return entry.isFile() ? [name] : [];
  });
}

function isFile(file) {
  return file !== null && fs.statSync(file, { throwIfNoEntry: false })?.isFile();
}

export async function runSandbox(rootDir, recon, opts = {}) {
  rootDir = path.resolve(rootDir);
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-sandbox-'));
  const copy = path.join(tempDir, opts.mode === 'nuclear' ? 'badtest 空格' : 'repo');
  const result = {
    hostOs, tempDir, tempDirCleaned: false, checks: [], findings: [],
    container: { available: false, executed: false, reason: '未请求容器检查' },
  };
  const timeout = opts.timeoutMs ?? 30000;
  const binTargets = recon.entrypoints?.bins ?? [];
  const add = (ruleId, severity, category, title, file, evidence, repro, recommendation, status = 'VERIFIED_FAIL') => {
    result.findings.push(makeFinding({
      ruleId, severity, category, status, confidence: 'HIGH',
      title, file, line: null, os: [hostOs], evidence, repro,
      rootCause: title, recommendation,
    }));
  };
  const run = (command, args, duration = timeout, env = process.env, workdir = copy) => spawnSync(command, args, {
    cwd: workdir, encoding: 'utf8', shell: false, windowsHide: true,
    timeout: duration, killSignal: 'SIGKILL', maxBuffer: 8 * 1024 * 1024, env,
  });

  try {
    fs.cpSync(rootDir, copy, {
      recursive: true,
      filter(source) {
        if (source === rootDir) return true;
        const name = path.basename(source);
        return !excluded.has(name) && !name.endsWith('.tgz') && !fs.lstatSync(source).isSymbolicLink();
      },
    });

    const manifestPath = path.join(copy, 'package.json');
    const manifestRes = isFile(manifestPath) ? readJsonSafe(manifestPath) : null;
    const manifest = manifestRes?.ok && manifestRes.data && typeof manifestRes.data === 'object' ? manifestRes.data : null;
    const bins = typeof manifest?.bin === 'string' ? [manifest.bin] : Object.values(manifest?.bin ?? {});
    if (manifest && manifest.private !== true && recon.tooling?.hasNpm) {
      const npmCache = path.join(tempDir, 'npm-cache');
      const args = ['pack', '--dry-run', '--json', '--ignore-scripts'];
      const env = { ...process.env, npm_config_cache: npmCache };
      let packed;
      if (process.platform === 'win32') {
        packed = run(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm.cmd ' + args.join(' ')], timeout, env);
      } else {
        packed = run('npm', args, timeout, env);
      }
      const repro = 'npm pack --dry-run --json --ignore-scripts';
      const check = { name: 'npm pack', passed: false };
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
      result.checks.push({ name: 'plugin bundle', file: relative, passed });
      if (!passed) add('PLUGIN_SANDBOX_BROKEN', 'P0-Blocker', 'PACKAGING', '洁净室插件包结构不完整', relative,
        `validJson=${validJson} hasLogo=${hasLogo} hasSkill=${hasSkill}`, 'badtest sandbox .',
        '确保 plugin.json 合法、logo 存在且包含至少一个 SKILL.md');
    }

    if (process.platform !== 'win32') {
      for (const file of files.filter((item) => item.endsWith('.sh'))) {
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
          : /^#!\s*(?:\/bin\/sh|\/usr\/bin\/env\s+sh)(?:\s|$)/.test(shebang) ? 'sh' : null;
        if (!shell) continue;
        const relative = toPosix(path.relative(copy, file));
        const checked = run(shell, ['-n', file]);
        result.checks.push({ name: shell + ' -n', file: relative, passed: checked.status === 0 });
        if (checked.status !== 0) {
          add('BUG_SHELL_SYNTAX', 'P0-Blocker', 'BUG', 'Shell 脚本语法错误', relative,
            (checked.stderr || checked.error?.code || 'Shell 语法检查失败').trim().slice(0, 180),
            shell + ' -n ' + JSON.stringify(relative), '修复 Shell 语法错误并确保与声明的解释器兼容');
        }
      }
    }

    if (opts.useContainer || opts.mode === 'nuclear') {
      const engine = recon.tooling?.containerEngine;
      const command = engine === 'orbstack' ? 'docker' : engine;
      result.container.reason = '未发现容器引擎';
      if (command) {
        const info = run(command, ['info'], 5000, process.env, os.tmpdir());
        result.container.reason = '容器服务不可用';
        if (info.status === 0) {
          const images = opts.mode === 'nuclear' ? ['node:22-slim', 'node:22-alpine'] : ['node:22-slim'];
          const containerChecks = images.map((image) => {
            const args = ['run', '--rm', '--network=none', '-v', copy + ':/workspace:ro', '-w', '/workspace', image];
            const targets = jsBins.length ? jsBins : [null];
            const runs = targets.map((file) => run(command, [...args, 'node',
              ...(file === null ? ['--version'] : ['--check', './' + toPosix(path.normalize(file))])]));
            return { image, passed: runs.every(({ status }) => status === 0) };
          });
          result.container = { available: true, executed: true, checks: containerChecks };
        }
      }
    }
  } finally {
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
