import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { isRuleSuppressed } from './fs-walk.mjs';
import { downgradeForTestDoc, isTestOrDocPath, makeFinding, maskSecret,
  parseInlineIgnores, readJsonSafe, safeReadText } from './utils.mjs';

const levels = ['P0-Blocker', 'P1-Critical', 'P2-Major', 'P3-Minor'];
const platforms = ['macos', 'windows', 'linux'];
const jsExt = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const codeExt = /\.(?:[cm]?[jt]s|[jt]sx|py|sh|bash|zsh|ps1|rs|go|rb|php|java|cs|ya?ml|toml|json|ini|conf)$/;
const packageImport = /\b(?:import\s*(?:\(\s*)?|require\s*\(\s*|(?:import|export)\s+[^;]*?\bfrom\s*)["'](@[^/"']+\/[^/"']+|[A-Za-z0-9_][^/"']*)([^"']*)["']/g;
const nodeBuiltins = new Set(builtinModules.flatMap(name => [name, name.replace(/^node:/, '')]));
const packageName = /^(?:@[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9][a-z0-9._-]*)$/i;
const undeclaredDependency = 'PKG_UNDECLARED_DEPENDENCY';
const undeclaredTitle = '生产代码引用未声明的第三方依赖';
const pythonDists = new Map(Object.entries({
  cv2: 'opencv-python', PIL: 'pillow', yaml: 'pyyaml', bs4: 'beautifulsoup4', sklearn: 'scikit-learn',
  dotenv: 'python-dotenv', webview: 'pywebview', wx: 'wxpython', dateutil: 'python-dateutil',
  Crypto: 'pycryptodome', jwt: 'pyjwt', fitz: 'pymupdf', docx: 'python-docx', pptx: 'python-pptx',
  magic: 'python-magic', usb: 'pyusb', serial: 'pyserial', gi: 'pygobject',
  win32api: 'pywin32', win32con: 'pywin32', win32gui: 'pywin32', pywintypes: 'pywin32',
  objc: 'pyobjc', Foundation: 'pyobjc', AppKit: 'pyobjc', Cocoa: 'pyobjc',
}));
const pythonStdlib = new Set([
  '__future__ _abc _aix_support _ast _asyncio _bisect _blake2 _bz2 _codecs _collections _collections_abc',
  '_compat_pickle _compression _contextvars _csv _ctypes _curses _datetime _decimal _elementtree _functools',
  '_gdbm _hashlib _heapq _imp _io _json _locale _lsprof _lzma _markupbase _md5 _msi _multibytecodec',
  '_multiprocessing _opcode _operator _osx_support _overlapped _pickle _posixshmem _posixsubprocess _py_abc',
  '_pydecimal _pyio _pylong _queue _random _sha1 _sha2 _sha3 _sha256 _sha512 _signal _sitebuiltins _socket',
  '_sqlite3 _sre _ssl _stat _statistics _string _strptime _struct _symtable _thread _threading_local',
  '_tkinter _tokenize _tracemalloc _typing _uuid _warnings _weakref _weakrefset _winapi _zoneinfo _zstd',
  'abc aifc antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii',
  'bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys',
  'compileall concurrent configparser contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses',
  'datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum errno faulthandler fcntl',
  'filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib',
  'grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools',
  'json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder',
  'msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse',
  'os ossaudiodev pathlib pdb pickle pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint',
  'profile pstats pty pwd py_compile pyclbr pydoc pydoc_data queue quopri random re readline reprlib resource',
  'rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtplib smtpd sndhdr socket',
  'socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct',
  'subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this',
  'threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo',
  'types typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound',
  'wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo compression annotationlib',
].join(' ').split(' '));

const normalizeDist = name => name.toLowerCase().replace(/[-_.]+/g, '-');
const pythonRequirement = /^\s*([a-z0-9][a-z0-9._-]*)(?=\s*(?:$|[<>=!~;@[\]#]))/i;

function pythonDependencies(files) {
  const manifests = files.filter(file => !file.isSymlink &&
    (/^requirements.*\.txt$/i.test(file.name) || file.name === 'pyproject.toml'));
  if (!manifests.length) return null;
  const declared = new Set();
  const localModules = new Set();
  const add = requirement => {
    const name = pythonRequirement.exec(requirement)?.[1];
    if (name) declared.add(normalizeDist(name));
  };
  for (const file of manifests) {
    const { text } = safeReadText(file.absPath);
    if (file.name !== 'pyproject.toml') {
      text.split(/\r?\n/).forEach(add);
      continue;
    }
    const sections = text.split(/^\s*\[([\w.-]+)\]\s*(?:#.*)?$/m);
    for (let index = 1; index < sections.length; index += 2) {
      const section = sections[index];
      const content = sections[index + 1];
      if (section === 'project' || section === 'project.optional-dependencies' ||
          section === 'dependency-groups') {
        const arrays = section === 'project'
          ? /^\s*dependencies\s*=\s*\[((?:#[^\r\n]*|"[^"]*"|'[^']*'|[^\]"'#])*)\]/gm
          : /^\s*[\w.-]+\s*=\s*\[((?:#[^\r\n]*|"[^"]*"|'[^']*'|[^\]"'#])*)\]/gm;
        for (const [, entries] of content.matchAll(arrays)) {
          for (const [token] of entries.matchAll(/#[^\r\n]*|"[^"]*"|'[^']*'/g)) {
            if (!token.startsWith('#')) add(token.slice(1, -1));
          }
        }
      } else if (/^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/.test(section)) {
        for (const [, name] of content.matchAll(/^\s*["']?([\w.-]+)["']?\s*=/gm)) {
          if (name !== 'python') declared.add(normalizeDist(name));
        }
      }
    }
  }
  for (const file of files) {
    if (file.ext !== '.py' || file.isSymlink) continue;
    localModules.add(path.basename(file.name, '.py'));
    for (const directory of file.dirPosix.split(path.posix.sep)) localModules.add(directory);
  }
  return { declared, localModules };
}

function pythonImports(line) {
  const from = /^from\s+([a-z_]\w*)(?:\.\w+)*\s+import\b/i.exec(line);
  if (from) return [from[1]];
  const imports = /^import\s+([^#;]+)/.exec(line);
  return imports ? imports[1].split(',').flatMap(item => /^\s*([a-z_]\w*)/i.exec(item)?.[1] ?? []) : [];
}

const secretPatterns = [
  new RegExp('\\b(?:AK' + 'IA|AS' + 'IA)[A-Z0-9]{16}\\b', 'g'),
  new RegExp('\\b(?:gh' + 'p|gh' + 'o|gh' + 'u|gh' + 's|gh' + 'r)_[A-Za-z0-9]{30,}\\b', 'g'),
  new RegExp('\\bgithub_' + 'pat_[A-Za-z0-9_]{30,}\\b', 'g'),
  new RegExp('\\b(?:sk|rk)_' + 'live_[A-Za-z0-9]{16,}\\b|\\bsk' + '-(?:proj-)?[A-Za-z0-9_-]{24,}\\b', 'g'),
  new RegExp('\\bxox' + '[abprs]-[A-Za-z0-9-]{12,}\\b', 'g'),
  new RegExp('-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?' + 'PRIVATE KEY-----', 'g'),
  new RegExp('\\bAI' + 'za[0-9A-Za-z_-]{35}\\b', 'g'),
  new RegExp('(?:["\\x27])?\\b(?:[\\w.-]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)|password|secret|token)(?:["\\x27])?\\s*[:=]\\s*["\\x27]([A-Za-z0-9_+./=-]{8,})["\\x27]', 'gi'),
  new RegExp('^\\s*(?:export\\s+)?(?:[\\w.-]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|CLIENT[_-]?SECRET)|PASSWORD|SECRET|TOKEN)\\s*=\\s*([A-Za-z0-9_+./=-]{8,})\\s*(?:#.*)?$', 'gi'),
];
const placeholder = /^(?:example|dummy|sample|placeholder|changeme|your[-_]|replace[-_]|test[-_]|process\.env\.|os\.environ\b|undefined|null)|^(?:x+|[*]+)$/i;

const devPath = new RegExp('["\\x27\\x60](?:/' + '(?:Users|home)/[^/"\\x27\\x60\\s]+/|[A-Za-z]:[\\\\/]+' + 'Users[\\\\/]+[^"\\x27\\x60]+[\\\\/])');
const tlsDisabled = new RegExp('(?:rejectUnauthorized\\s*:\\s*false|NODE_TLS_REJECT_' + 'UNAUTHORIZED\\s*[:=]\\s*["\\x27]?0\\b|\\bverify\\s*=\\s*False\\b|InsecureSkipVerify\\s*:\\s*true\\b|ssl\\._create_unverified_context\\b)');
const evalExec = new RegExp('(?:^|[^\\w.])(?:ev' + 'al\\s*\\(|new\\s+Function\\s*\\(|ex' + 'ec\\s*\\()|\\bpickle\\.loads?\\s*\\(|\\byaml\\.load\\s*\\((?![^)]*Loader\\s*=)');
const shellCommand = new RegExp('\\b(?:ex' + 'ec(?:Sync)?|spawn(?:Sync)?|subprocess\\.(?:run|Popen|call)|os\\.system)\\s*\\(');
const destructiveCommand = new RegExp('(?:^|[;&|\\s"\\x27\\x60])r' + 'm\\s+-[a-z]*r[a-z]*\\s+', 'i');
const shellTrue = /\bshell\s*[:=]\s*(?:true|True)\b/;
const dynamicValue = /\$\{|(?:["'\x60])\s*\+|\+\s*(?:["'\x60])|\bf["']/;
const errorExit = new RegExp('\\b(?:process\\.ex' + 'it\\(\\s*0\\s*\\)|sys\\.exit\\(\\s*0\\s*\\)|exit\\s+0\\b)');
const socket = /\b(?:fetch|axios(?:\.\w+)?|requests\.(?:get|post|put|delete|request|patch)|http[s]?\.(?:request|get))\s*\(/;
const spawnCall = /\b(?:spawnSync|execSync|execFileSync|subprocess\.(?:run|check_call|check_output))\s*\(/;
const wildcardOrigin = /(?:\borigin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"])/i;
const allowCreds = /(?:\bcredentials\s*:\s*true|Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]true['"])/i;
const ignoredConfigLine = /^(?:\/\/|#(?!\!)|\*|<!--)|^(?:export\s+)?const\s+\w+\s*=\s*(?:\/|new RegExp\b)/;

function maskLine(text) {
  let masked = text;
  const secrets = [];
  for (const pattern of secretPatterns) {
    for (const match of text.matchAll(pattern)) {
      const value = match[1] ?? match[0];
      if (!placeholder.test(value)) secrets.push(value);
    }
  }
  for (const secret of new Set(secrets.sort((a, b) => b.length - a.length))) {
    masked = masked.replaceAll(secret, maskSecret(secret));
  }
  return { masked, secrets: [...new Set(secrets)] };
}

function sameVersionFamily(relative) {
  const dir = path.posix.dirname(relative);
  return /^(?:\.)?(?:claude|codex)-plugin$/.test(dir) ? '.' : dir;
}

export function scanReleaseRules(rootDir, walkResult, recon, opts = {}) {
  rootDir = path.resolve(rootDir);
  const findings = [];
  const ignoreCfg = opts.ignoreCfg ?? walkResult.ignoreCfg;
  const target = new Set(opts.targetOs ?? platforms);
  const os = platforms.filter(item => target.has(item));
  const byPackageDir = new Map();
  const tsPaths = new Map();
  const pythonDeps = pythonDependencies(walkResult.files);

  function emit(file, ruleId, rank, title, recommendation, detail = {}) {
    const { line = null, evidence = file, ignored = new Set(), rootCause = title,
      confidence = 'HIGH', downgrade = true } = detail;
    if (!os.length || ignored.has(ruleId) || ignored.has('*') || isRuleSuppressed(ignoreCfg, ruleId, file)) return;
    const isTestOrDoc = isTestOrDocPath(file);
    const severity = downgrade && isTestOrDoc ? downgradeForTestDoc(levels[rank]) : levels[rank];
    const category = ruleId.startsWith('SEC_') || /REL_(?:SECRET_LEAK|ENV_TRACKED)/.test(ruleId) ? 'SECURITY' :
      ruleId.startsWith('FOOL_') || ruleId.startsWith('NET_') ? 'FOOLPROOF' : 'PACKAGING';
    findings.push(makeFinding({ ruleId, severity, category, confidence, os, title, file, line,
      evidence, rootCause, recommendation, isTestOrDoc }));
  }
  if (!walkResult.files.some(file => !file.dirPosix && /^(?:licen[cs]e|copying)(?:[.-].+)?$/i.test(file.name))) {
    emit('LICENSE', 'REL_MISSING_LICENSE', 2, '发布缺少许可证文件', '在项目根目录添加许可证文件');
  }

  const versionFamilies = new Map();
  for (const [file, version] of Object.entries(recon?.versionsByManifest ?? {})) {
    const family = sameVersionFamily(file);
    if (!versionFamilies.has(family)) versionFamilies.set(family, []);
    versionFamilies.get(family).push([file, version]);
  }
  for (const versions of versionFamilies.values()) {
    const baseline = versions.find(([file]) => path.posix.basename(file) === 'package.json') ?? versions[0];
    for (const [file, version] of versions) {
      if (version !== baseline[1]) emit(file, 'REL_VERSION_DRIFT', 1, '发布清单版本不一致',
        '同步同一发布单元的版本', { evidence: file + ' ' + version + ' / ' + baseline.join(' ') });
    }
  }

  for (const file of walkResult.files) {
    if (file.isSymlink) continue;
    if (file.name === 'tsconfig.json') {
      const { data } = readJsonSafe(file.absPath);
      tsPaths.set(file.dirPosix, Object.keys(data?.compilerOptions?.paths ?? {}));
    }
    if (file.name !== 'package.json') continue;
    const { data } = readJsonSafe(file.absPath);
    if (!data || typeof data !== 'object') continue;
    byPackageDir.set(file.dirPosix, data);
    if (data.private !== true && !Array.isArray(data.files) &&
        !fs.existsSync(path.join(path.dirname(file.absPath), '.npmignore'))) {
      emit(file.relPosix, 'REL_PKG_NO_FILES', 2, 'npm 包缺少发布文件范围', '通过 files 或 .npmignore 限定发布文件');
    }
  }

  function packageFor(dir) {
    while (dir) {
      if (byPackageDir.has(dir)) return byPackageDir.get(dir);
      const parent = path.posix.dirname(dir);
      dir = parent === '.' ? '' : parent;
    }
    return byPackageDir.get('');
  }

  function matchesTsPath(dir, specifier) {
    while (true) {
      const aliases = tsPaths.get(dir);
      if (aliases) return aliases.some(alias => {
        const wildcard = alias.indexOf('*');
        if (wildcard < 0) return alias === specifier;
        const prefix = alias.slice(0, wildcard);
        const suffix = alias.slice(wildcard + 1);
        return specifier.length >= prefix.length + suffix.length &&
          specifier.startsWith(prefix) && specifier.endsWith(suffix);
      });
      if (!dir) return false;
      const parent = path.posix.dirname(dir);
      dir = parent === '.' ? '' : parent;
    }
  }

  for (const file of walkResult.files) {
    const relative = file.relPosix;
    const envFile = /^\.env(?:$|\.)/i.test(file.name);
    const envTemplate = /\.(?:example|sample|template)(?:\.|$)/i.test(file.name);
    if (envFile && !envTemplate) {
      emit(relative, 'REL_ENV_TRACKED', 0, file.gitMode ? '环境配置已被 Git 跟踪' : '环境配置未被 .gitignore 忽略',
        '将其加入 .gitignore、移除 Git 跟踪并仅提交脱敏模板', { downgrade: false });
    }
    if (file.size > 5 * 1024 * 1024) {
      emit(relative, 'REL_LARGE_FILE', 2, '文件体积超过 5 MiB', '使用发布附件或 Git LFS',
        { evidence: String(file.size) + ' bytes' });
    }
    if (file.isSymlink) continue;
    const input = safeReadText(file.absPath);
    if (!input.ok || input.isBinary) continue;
    const lines = input.text.split(/\r\n|\n|\r/);
    const code = codeExt.test(file.ext) || lines[0].startsWith('#!') || file.name === 'Dockerfile';
    const js = jsExt.test(file.ext);
    const python = file.ext === '.py';
    const production = !isTestOrDocPath(relative);
    const pkg = js && production ? packageFor(file.dirPosix) : undefined;
    let inComment = false;
    let pythonString;
    for (const [index, original] of lines.entries()) {
      const ignored = parseInlineIgnores(original, lines[index - 1]);
      const { masked, secrets } = maskLine(original);
      const detail = { line: index + 1, evidence: masked.trim(), ignored };
      for (const secret of secrets) {
        emit(relative, 'REL_SECRET_LEAK', 0, '文件含疑似明文密钥', '撤销并轮换密钥，通过环境变量或密钥存储注入',
          { ...detail, evidence: maskSecret(secret), downgrade: false });
      }
      if (!code) continue;
      let line = original.trim();
      if (inComment) {
        const end = line.indexOf('*/');
        if (end < 0) continue;
        line = line.slice(end + 2).trim();
        inComment = false;
      }
      if (line.startsWith('/*')) {
        const end = line.indexOf('*/', 2);
        if (end < 0) {
          inComment = true;
          continue;
        }
        line = line.slice(end + 2).trim();
      }
      if (!line || ignoredConfigLine.test(line)) continue;
      const emitLine = (id, rank, title, recommendation, extra) =>
        emit(relative, id, rank, title, recommendation, { ...detail, ...extra });
      if (devPath.test(line)) emitLine('REL_HARDCODED_DEV_PATH', 1, '代码写死了开发机路径',
        '通过配置或平台路径 API 解析路径');
      if (pkg) for (const [, dependency, subpath] of line.matchAll(packageImport)) {
        const declared = [pkg.dependencies, pkg.optionalDependencies, pkg.peerDependencies]
          .some(deps => deps && Object.hasOwn(deps, dependency));
        if (declared) continue;
        if (pkg.devDependencies && Object.hasOwn(pkg.devDependencies, dependency)) {
          emitLine('REL_DEVDEP_IN_PROD', 0, '生产代码引用仅开发依赖',
            '将运行时依赖移入 dependencies 或移除引用', { evidence: dependency });
        } else if (!dependency.startsWith('node:') && !nodeBuiltins.has(dependency) &&
            !dependency.startsWith('#') && dependency !== pkg.name && packageName.test(dependency) &&
            !matchesTsPath(file.dirPosix, dependency + subpath)) {
          emitLine(undeclaredDependency, 1, undeclaredTitle, '在 package.json 中声明运行时依赖', { evidence: dependency });
        }
      }
      if (python && production && pythonDeps) {
        if (pythonString) {
          if (original.includes(pythonString)) pythonString = undefined;
        } else {
          const triple = /^(?:[\w.]+\s*=\s*)?[rRuUbBfF]*("""|''')/.exec(line)?.[1];
          if (triple && line.indexOf(triple) === line.lastIndexOf(triple)) pythonString = triple;
          for (const modName of pythonImports(original)) {
            const normal = normalizeDist(modName);
            if (!pythonStdlib.has(modName) && !pythonDeps.localModules.has(modName) &&
                !pythonDeps.declared.has(normal) && !pythonDeps.declared.has(pythonDists.get(modName))) {
              emitLine(undeclaredDependency, 1, undeclaredTitle, '在 Python 项目清单中声明运行时依赖',
                { confidence: 'MEDIUM', evidence: modName });
            }
          }
        }
      }
      if ((js || python) && evalExec.test(line)) emitLine('SEC_EVAL_EXEC', 1,
        '动态执行代码', '使用结构化解析或显式函数映射');
      const lookahead = lines.slice(index, index + 8).join('\n').split(/(?:;|\n\s*\n)/, 1)[0];
      if (shellCommand.test(line) && (dynamicValue.test(line) ||
          shellTrue.test(lookahead) && !/^\w+\(\s*['"][^'"]+['"]\s*,\s*\[/.test(line))) {
        emitLine('SEC_SHELL_INJECTION', 1, 'Shell 命令接收动态输入',
          '关闭 shell 并通过参数数组传递经过校验的输入');
      }
      if (tlsDisabled.test(line)) emitLine('SEC_TLS_DISABLED', 0,
        'TLS 证书校验被禁用', '启用证书校验并配置受信任的 CA');
      if (wildcardOrigin.test(line) && allowCreds.test(lookahead) ||
          allowCreds.test(line) && wildcardOrigin.test(lines.slice(Math.max(0, index - 7), index).join('\n'))) {
        emitLine('SEC_CORS_WILDCARD_CREDS', 1, 'CORS 同时允许任意来源和凭据',
          '为凭据请求配置明确的来源列表');
      }
      const catchWindow = lines.slice(index, index + 4).join('\n');
      if (/\bcatch\s*(?:\([^)]*\)\s*)?\{\s*\}/.test(catchWindow) && /\bcatch\b/.test(line) ||
          /^except(?:\s+[^:]+)?:\s*(?:pass\b|$)/.test(line) &&
          (/:\s*pass\b/.test(line) || /^\s+pass\s*$/.test(lines[index + 1] ?? ''))) {
        emitLine('FOOL_EMPTY_CATCH', 2, '异常处理分支为空', '记录异常并处理中断或恢复路径');
      }
      if ((socket.test(line) || spawnCall.test(line) && !/\bfunction\s+\w+\s*\(/.test(line)) &&
          !/\b(?:timeout|signal|AbortSignal)\b/.test(lookahead)) {
        emitLine('FOOL_MISSING_TIMEOUT', 2, '外部请求或同步进程缺少超时',
          '显式设置超时或传入取消信号');
      }
      if (/\bdebugger\s*(?:;|$)|\bconsole\.debug\s*\(|\bbreakpoint\s*\(|\bpdb\.set_trace\s*\(/.test(line)) {
        emitLine('FOOL_DEBUG_LEFTOVER', 3, '代码含调试语句', '移除断点或使用可配置日志');
      }
      if (errorExit.test(line) && /(?:catch\b|except\b|error\b|fail|(\|\|))/.test(
          lines.slice(Math.max(0, index - 3), index + 1).join('\n').toLowerCase())) {
        emitLine('FOOL_EXIT_ZERO_ON_ERROR', 1, '错误路径返回成功退出码', '失败时返回非零退出码');
      }
      if (destructiveCommand.test(line) && /\$(?:\{[^}]+\}|[a-zA-Z_]\w*)/.test(line) &&
          !/\$\{[^}]+:\?/.test(line)) {
        emitLine('FOOL_UNSAFE_RM', 1, '递归删除使用未校验的动态路径',
          '校验删除路径非空且位于允许目录内', { confidence: 'MEDIUM' });
      }
      if (/\b(?:listen|bind|run)\s*\([^)]*["'](?:localhost|127\.0\.0\.1|::1)["']|(?:--host|--bind)\s+(?:localhost|127\.0\.0\.1)\b/.test(line)) {
        emitLine('NET_LOCALHOST_BIND', 3, '监听地址固定为本机回环地址', '允许通过配置设置监听地址');
      }
    }
  }
  return findings;
}
