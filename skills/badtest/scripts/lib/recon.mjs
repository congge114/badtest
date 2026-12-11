import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { walkRepo } from './fs-walk.mjs';
import { assertLoopbackUrl, isHttpRoute } from './fuzz-http.mjs';
import { commandExists, envNamePattern, readJsonSafe, runCmdSync, safeReadText, toPosix } from './utils.mjs';

const manifestNames = new Set(['package.json', 'plugin.json', 'pyproject.toml', 'Cargo.toml',
  'go.mod', 'requirements.txt', 'setup.py', 'setup.cfg', 'Gemfile', 'pom.xml', 'build.gradle',
  'composer.json', 'deno.json', 'deno.jsonc', 'Dockerfile', 'Makefile', 'pytest.ini',
  'requirements-dev.txt', '.badtest.json']);
const languageByExt = {
  '.js': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript', '.jsx': 'JavaScript',
  '.ts': 'TypeScript', '.tsx': 'TypeScript', '.mts': 'TypeScript', '.cts': 'TypeScript',
  '.py': 'Python', '.rs': 'Rust', '.go': 'Go', '.sh': 'Shell', '.bash': 'Shell', '.ps1': 'PowerShell',
  '.c': 'C', '.cpp': 'C++', '.cs': 'C#', '.java': 'Java', '.rb': 'Ruby', '.php': 'PHP',
  '.swift': 'Swift', '.kt': 'Kotlin', '.lua': 'Lua',
};
const playbooks = {
  cli: 'cli-attacks.md', 'web-api': 'web-api-attacks.md', 'web-ui': 'web-ui-attacks.md',
  'library-sdk': 'library-sdk-attacks.md', 'agent-plugin': 'agent-plugin-attacks.md',
  'mcp-server': 'agent-plugin-attacks.md', 'shell-script': 'desktop-script-attacks.md',
  'desktop-app': 'desktop-script-attacks.md',
};

function isCaseSensitiveFs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-'));
  try {
    fs.writeFileSync(path.join(dir, 'probe'), '');
    return !fs.existsSync(path.join(dir, 'PROBE'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

export function readProjectConfig(rootDir) {
  const file = path.join(rootDir, '.badtest.json');
  const exists = Boolean(fs.lstatSync(file, { throwIfNoEntry: false }));
  const validationErrors = [];
  const result = { exists, valid: false, error: null, data: null, validationErrors };
  if (!exists) return result;
  try {
    const parsed = JSON.parse(safeReadText(file).text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      validationErrors.push('.badtest.json 必须包含一个 JSON 对象');
    } else {
      const nonEmptyString = value => typeof value === 'string' && value.trim().length > 0 && !value.includes('\0');
      const relativeFile = value => {
        if (!nonEmptyString(value) || /^(?:[a-z]:|[\\/])/i.test(value.trim())) return false;
        const components = value.split(/[\\/]/);
        return !components.includes('..') && components.some(part => part && part !== '.');
      };
      const writeTemplate = value => nonEmptyString(value) && value.includes('{id}');
      const validators = {
        httpUrl: value => {
          try { return Boolean(assertLoopbackUrl(value)); } catch { return false; }
        },
        httpRoutes: value => Array.isArray(value) && value.every(isHttpRoute),
        configFiles: value => Array.isArray(value) && value.every(relativeFile),
        entrypoints: value => Array.isArray(value) && value.every(nonEmptyString),
        timeoutMs: value => Number.isInteger(value) && value >= 1 && value <= 2147483647,
        expectWrite: value => typeof value === 'boolean',
        allowEnv: value => Array.isArray(value) && value.every(name => typeof name === 'string' && envNamePattern.test(name)),
        expectWriteKeys: value => writeTemplate(value) ||
          (Array.isArray(value) && value.length > 0 && value.every(writeTemplate)),
        allowGracefulReject: value => typeof value === 'boolean',
      };
      const command = value => nonEmptyString(value) ||
        (Array.isArray(value) && value.length > 0 && value.every(nonEmptyString));
      for (const key of ['testCmd', 'buildCmd', 'startCmd', 'lifecycleCmd']) validators[key] = command;
      for (const key of ['hostilePath', 'readonlySource', 'localeTz', 'caseSensitive', 'hostileEnv']) {
        validators[key] = value => typeof value === 'boolean';
      }
      for (const [key, validate] of Object.entries(validators)) {
        if (Object.hasOwn(parsed, key) && !validate(parsed[key])) validationErrors.push(key + ' 的值无效');
      }
      if (!validationErrors.length) {
        const data = Object.fromEntries(Object.keys(validators)
          .filter(key => Object.hasOwn(parsed, key))
          .map(key => [key, typeof parsed[key] === 'string' ? parsed[key].trim() : parsed[key]]));
        return { ...result, valid: true, data };
      }
    }
    return { ...result, error: validationErrors.join('; ') };
  } catch (error) {
    return { ...result, error: error.message };
  }
}

export function runRecon(rootDir, walkResult = walkRepo(rootDir)) {
  rootDir = walkResult.rootDir;
  const { files, isGitRepo, skippedCount } = walkResult;
  const manifests = files.filter(file => manifestNames.has(file.name));
  const versionsByManifest = {};
  const archetypes = new Set();
  const projectConfig = readProjectConfig(rootDir);
  const configFiles = projectConfig.data?.configFiles;
  const entrypoints = { bins: [], exports: [], scripts: {}, skills: [], shellScripts: [],
    pythonMains: [], pyinstallerSpecs: [], pythonTests: [], pytestConfig: [], testCommands: [],
    configFiles: Array.isArray(configFiles) ? configFiles.filter(file => typeof file === 'string') : [] };
  const configuredOs = new Set();
  const workflows = [];
  let name;
  let version;
  for (const file of manifests) {
    if (file.isSymlink) continue;
    if (file.ext !== '.json') {
      if (['pyproject.toml', 'Cargo.toml', 'setup.cfg'].includes(file.name)) {
        const match = /^\s*version\s*=\s*["']([^"']+)["']/m.exec(safeReadText(file.absPath).text);
        if (match) versionsByManifest[file.relPosix] = match[1];
      }
      continue;
    }
    const { data } = readJsonSafe(file.absPath);
    if (!data || typeof data !== 'object') continue;
    if (typeof data.version === 'string') versionsByManifest[file.relPosix] = data.version;
    if (!file.dirPosix && ['package.json', 'plugin.json'].includes(file.name)) {
      name ??= data.name;
      version ??= data.version;
    }
    if (file.name === 'plugin.json') archetypes.add('agent-plugin');
    if (file.name !== 'package.json') continue;
    const bins = typeof data.bin === 'string' ? [data.bin] : Object.values(data.bin ?? {});
    const collectExports = value => {
      if (typeof value === 'string' && value.startsWith('./')) {
        entrypoints.exports.push(toPosix(path.join(file.dirPosix, value)));
      } else if (value && typeof value === 'object') Object.values(value).forEach(collectExports);
    };
    for (const bin of bins) {
      if (typeof bin === 'string') entrypoints.bins.push(toPosix(path.join(file.dirPosix, bin)));
    }
    collectExports(data.exports);
    if (typeof data.main === 'string') entrypoints.exports.push(toPosix(path.join(file.dirPosix, data.main)));
    for (const [key, command] of Object.entries(data.scripts ?? {})) {
      entrypoints.scripts[file.dirPosix ? file.dirPosix + '/' + key : key] = command;
    }
    if (file.dirPosix && Object.hasOwn(data.scripts ?? {}, 'test')) {
      entrypoints.testCommands.push({ id: 'npm-test:' + file.dirPosix, label: file.dirPosix + ' npm test',
        cmd: 'npm', args: ['test'], cwd: file.dirPosix, source: file.relPosix });
    }
    if (bins.length) archetypes.add('cli');
    if (data.exports || data.main || data.types) archetypes.add('library-sdk');
    const deps = { ...data.dependencies, ...data.devDependencies, ...data.peerDependencies };
    if (['express', 'fastify', 'koa', 'hono', '@nestjs/core'].some(key => key in deps)) archetypes.add('web-api');
    if (['react', 'vue', 'svelte', 'next', 'nuxt', '@angular/core'].some(key => key in deps)) archetypes.add('web-ui');
    if (['electron', '@tauri-apps/api'].some(key => key in deps)) archetypes.add('desktop-app');
    if ('@modelcontextprotocol/sdk' in deps) archetypes.add('mcp-server');
  }
  const pythonTestFiles = [];
  for (const file of files) {
    if (file.name === 'SKILL.md') entrypoints.skills.push(file.relPosix);
    if (['.sh', '.bash', '.ps1'].includes(file.ext)) entrypoints.shellScripts.push(file.relPosix);
    if (!file.isSymlink) {
      if (file.name === 'pyproject.toml' || /^requirements.*\.txt$/.test(file.name)) {
        const content = safeReadText(file.absPath).text;
        if (/\b(?:fastapi|flask|django|starlette|uvicorn)\b/i.test(content)) archetypes.add('web-api');
        if (/\b(?:pywebview|pyqt\w*|pyside\w*|wxpython|kivy|customtkinter)\b/i.test(content)) archetypes.add('desktop-app');
        if (file.name === 'pyproject.toml' && /^\s*\[tool\.pytest/m.test(content)) entrypoints.pytestConfig.push(file.relPosix);
      }
      if (!file.dirPosix && ['main.py', 'app.py', 'cli.py', '__main__.py'].includes(file.name)) entrypoints.pythonMains.push(file.relPosix);
      if (file.ext === '.spec') {
        entrypoints.pyinstallerSpecs.push(file.relPosix);
        archetypes.add('desktop-app');
      }
      if (file.name === 'pytest.ini') entrypoints.pytestConfig.push(file.relPosix);
      if (/^(?:test_.*|.*_test)\.py$/.test(file.name)) pythonTestFiles.push(file.relPosix);
    }
    if (/^\.github\/workflows\/.+\.ya?ml$/i.test(file.relPosix) && !file.isSymlink) {
      workflows.push(file.relPosix);
      let matrixIndent = Infinity;
      let runnerIndent = Infinity;
      let scalarIndent = Infinity;
      for (const original of safeReadText(file.absPath).text.split(/\r?\n/)) {
        const line = original.replace(/(?:^|\s+)#.*$/, '');
        if (!line.trim()) continue;
        const indent = line.length - line.trimStart().length;
        if (indent > scalarIndent) continue;
        scalarIndent = Infinity;
        if (indent <= matrixIndent) matrixIndent = Infinity;
        const item = /^\s*-\s+(.*)$/.exec(line);
        if (indent < runnerIndent || (indent === runnerIndent && !item)) runnerIndent = Infinity;
        const key = /^\s*(?:-\s+)?([\w-]+):(?:\s+(.*)|\s*)$/.exec(line);
        let runners = item && indent >= runnerIndent ? item[1] : '';
        if (key) {
          const [, name, value = ''] = key;
          if (/^[|>][1-9+-]*$/.test(value)) scalarIndent = indent;
          if (name === 'matrix') {
            matrixIndent = indent;
            runners = /[{,]\s*os:\s*(\[[^\]]*\]|[^,}]+)/.exec(value)?.[1] ?? '';
          } else if (name === 'runs-on' || (name === 'os' && indent > matrixIndent)) {
            runners = value;
            if (!value) runnerIndent = indent;
          }
        }
        for (const candidate of runners.replace(/^\s*\[|\]\s*$/g, '').split(',')) {
          const runner = /^(?:['"])?(ubuntu|linux|macos|windows)-[\w.-]+(?:['"])?$/i.exec(candidate.trim())?.[1].toLowerCase();
          if (runner) configuredOs.add(runner === 'ubuntu' ? 'linux' : runner);
        }
      }
    }
    if (file.name === '.mcp.json' || /^mcp[-_]server\./i.test(file.name)) archetypes.add('mcp-server');
  }
  entrypoints.pythonTests = [...entrypoints.pytestConfig, ...pythonTestFiles].slice(0, 20);
  const addTestCommand = (id, label, argv, source) => {
    const [cmd, ...args] = argv;
    if (cmd) entrypoints.testCommands.push({ id, label, cmd, args, source });
  };
  const testCmd = projectConfig.data?.testCmd;
  if (Array.isArray(testCmd) && testCmd.every(value => typeof value === 'string')) {
    addTestCommand('config', 'testCmd', testCmd, '.badtest.json');
  } else if (typeof testCmd === 'string') {
    addTestCommand('config', 'testCmd', testCmd.trim().split(/\s+/), '.badtest.json');
  }
  if (entrypoints.pythonTests.length) addTestCommand('pytest', 'pytest', ['pytest'], entrypoints.pythonTests[0]);
  if (Object.hasOwn(entrypoints.scripts, 'test')) addTestCommand('npm-test', 'npm test', ['npm', 'test'], 'package.json');
  for (const file of manifests.filter(file => !file.dirPosix && !file.isSymlink)) {
    if (file.name === 'Cargo.toml') addTestCommand('cargo-test', 'cargo test', ['cargo', 'test'], file.relPosix);
    if (file.name === 'go.mod') addTestCommand('go-test', 'go test', ['go', 'test', './...'], file.relPosix);
  }
  if (entrypoints.skills.length) archetypes.add('agent-plugin');
  if (entrypoints.shellScripts.length) archetypes.add('shell-script');
  if (!archetypes.size) archetypes.add('generic');
  const git = args => isGitRepo ? runCmdSync('git', args, { cwd: rootDir }) : null;
  const branch = git(['branch', '--show-current']);
  const status = git(['status', '--porcelain']);
  const hasDocker = commandExists('docker');
  const hasPodman = commandExists('podman');
  const hasOrbstack = process.platform === 'darwin' && (commandExists('orb') || commandExists('orbctl'));
  const languages = [...new Set(files.map(file => languageByExt[file.ext]).filter(Boolean))];
  const pythonPath = process.platform === 'win32' ? ['Scripts', 'python.exe'] : ['bin', 'python'];
  const pythonBin = ['.venv', 'venv'].map(dir => path.join(rootDir, dir, ...pythonPath))
    .find(file => fs.statSync(file, { throwIfNoEntry: false })?.isFile()) ??
    (commandExists('python3') ? 'python3' : commandExists('python') ? 'python' : null);
  const pythonModuleExists = module => Boolean(pythonBin &&
    runCmdSync(pythonBin, ['-m', module, '--version'], { cwd: rootDir, timeout: 4000 }).ok);
  const pytestCmd = pythonModuleExists('pytest') ? [pythonBin, '-m', 'pytest'] :
    commandExists('pytest') && runCmdSync('pytest', ['--version'], { cwd: rootDir, timeout: 4000 }).ok ? ['pytest'] : null;
  return {
    rootDir, name: name ?? path.basename(rootDir), version: version ?? Object.values(versionsByManifest)[0] ?? null,
    host: { platform: process.platform, release: os.release(), arch: process.arch,
      nodeVersion: process.version, tmpdir: os.tmpdir(), isCaseSensitiveFs: isCaseSensitiveFs() },
    isGitRepo, gitBranch: branch?.ok ? branch.stdout.trim() || null : null,
    gitDirty: Boolean(status?.ok && status.stdout.trim()), fileCount: files.length, skippedCount,
    archetypes: [...archetypes], languages,
    manifests: manifests.map(file => file.relPosix), versionsByManifest, entrypoints, projectConfig,
    ci: { workflows, configuredOs: [...configuredOs], testedOs: [...configuredOs], has3OsMatrix: configuredOs.size === 3 },
    tooling: { hasDocker, hasPodman, hasOrbstack,
      containerEngine: hasOrbstack ? 'orbstack' : hasDocker ? 'docker' : hasPodman ? 'podman' : null,
      hasPython: Boolean(pythonBin), pythonBin,
      hasPytest: pytestCmd !== null, pytestCmd,
      hasPyinstaller: entrypoints.pyinstallerSpecs.length > 0 &&
        (commandExists('pyinstaller') || pythonModuleExists('PyInstaller')),
      hasCargo: commandExists('cargo'),
      hasGo: commandExists('go'), hasNpm: commandExists('npm'), hasPnpm: commandExists('pnpm'),
      hasYarn: commandExists('yarn'), hasShellcheck: commandExists('shellcheck') },
    recommendedPlaybooks: [...new Set([...archetypes].map(type => playbooks[type]).filter(Boolean)),
      'cross-os-matrix.md', 'foolproofing-rubric.md', 'report-template.md'],
  };
}
