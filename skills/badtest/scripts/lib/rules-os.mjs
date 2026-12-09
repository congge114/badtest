import fs from 'node:fs';
import path from 'node:path';
import { isRuleSuppressed } from './fs-walk.mjs';
import { detectPlatformGuard, downgradeForTestDoc, isTestOrDocPath, makeFinding,
  parseInlineIgnores, readJsonSafe, safeReadText } from './utils.mjs';

const platforms = ['macos', 'windows', 'linux'];
const levels = ['P0-Blocker', 'P1-Critical', 'P2-Major', 'P3-Minor'];
const jsExt = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const sourceExt = /\.(?:[cm]?[jt]s|[jt]sx|py|sh|bash|zsh|ps1|rs|go|rb|php|c|cc|cpp|h|hpp|java|cs|ya?ml|toml|json|bat|cmd)$/;
const winNames = /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[ .]*\.|[ .]*$)/i;
const illegalName = /[<>:"\\|?*\u0000-\u001f]|[ .]$/;
const unixCmd = '(?:sh|bash|chmod|chown|cp|rm|mv|mkdir|ln|cat|grep|sed|awk|find|touch|which|env|ls|curl|tar|head|tail|xargs|sleep|true|false|pwd)';
const npmUnixCmd = new RegExp('(?:^|[;&|]\\s*)' + unixCmd + '(?=\\s|$)');
const spawnUnixCmd = new RegExp('\\b(?:spawn(?:Sync)?|execFile(?:Sync)?|exec(?:Sync)?|subprocess\\.(?:run|Popen|call|check_call|check_output)|Command::new)\\s*\\(\\s*\\[?\\s*["\\x27](?:/[^"\\x27\\s]*/)?' + unixCmd + '(?=[\\s"\\x27])');

// 每条规则的匹配项只描述本机或命令行为。
const codeRules = [
  ['WIN_HARDCODED_TMP', 1, /["'\x60]\/(?:tmp|var\/tmp)(?:\/|["'\x60])/, '写死了 Unix 临时目录', '使用 os.tmpdir() 或平台临时目录 API'],
  ['WIN_HARDCODED_PATH_SEP', 2, /(?:\b(?:dir|base|root|cwd|folder|home|prefix|parent|[A-Za-z_$]*(?:[Pp]ath|Dir))\s*\+\s*["'\x60](?:\/|\\{2})["'\x60]|\.split\(\s*["'](?:\/|\\{2})["']\s*\)|\$\{[^}]*(?:dir|Dir|root|Path|path)[^}]*\}(?:\/|\\{2}))/, '用固定分隔符处理路径', '使用 path.join() 或平台路径 API'],
  ['WIN_UNIX_CMD_SPAWN', 1, spawnUnixCmd, '子进程依赖 Unix 命令', '使用跨系统 API 或按平台选择命令'],
  ['WIN_NODE_SPAWN_CMD', 1, /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*["'](?:npm|npx|pnpm|yarn)(\.cmd)?["']/, '直接启动包管理器时未适配 Windows', '按平台解析包管理器入口'],
  ['WIN_ENV_HOME', 2, /\bprocess\.env(?:\.HOME|\[['"]HOME['"]\])|\bos\.(?:getenv|environ\.get)\(\s*['"]HOME['"]|\$HOME\b/, '依赖 HOME 环境变量', '使用 os.homedir() 或等效 API'],
  ['WIN_PATH_DELIMITER', 2, /\b(?:PATH|Path|pathEnv)\b.*\.(?:split|join)\(\s*['"][:;]['"]/, '写死了 PATH 列表分隔符', '使用 path.delimiter 或 os.pathsep'],
  ['WIN_PY_OPEN_ENCODING', 1, /\b(?:io\.)?open\s*\((?![^)]*\bencoding\s*=)(?![^)]*["'][rwaxt+]*b[rwaxt+]*["'])[^)]*\)/, '文本 open() 依赖系统默认编码', '显式传入 encoding="utf-8"', '.py'],
  ['WIN_POSIX_FORK', 1, /\b(?:os\.fork(?:pty)?|\b(?:pcntl_)?fork)\s*\(/, '调用了 Windows 不支持的 POSIX fork', '改用跨系统子进程 API', 'fork'],
  ['WIN_POSIX_SIGNAL', 2, /\b(?:SIGUSR[12]|SIGHUP|SIGQUIT|SIGALRM|SIGPIPE|SIGSTOP|SIGCONT)\b/, '依赖 Windows 不支持的 POSIX 信号', '使用平台支持的中断机制'],
  ['WIN_PS_ENCODING', 2, /\b(?:Out-File|Set-Content)\b(?![^|;]*-Encoding\b)/i, 'PowerShell 写文件使用隐式编码', '显式传入 -Encoding', '.ps1'],
  ['MAC_GNU_SED', 1, /\bsed\b[^\n|;&]*(?:\s-r\b|\s-i(?:\s+(?!["']{2}\s)(?:['"]?s[^A-Za-z]|\$)|\s*(?:$|[|;&]))|--(?:in-place|regexp-extended)\b)/, 'sed 使用 GNU 参数', '使用 BSD 与 GNU 都支持的参数'],
  ['MAC_GNU_DATE', 1, /\bdate\s+(?:[^|;&]*\s)?(?:-[dI]\b|--(?:date|iso-8601)\b)/, 'date 使用 GNU 参数', '使用跨系统日期 API'],
  ['MAC_GNU_GREP', 1, /\bgrep\s+(?:[^|;&]*\s)?(?:-[A-Za-z]*P[A-Za-z]*\b|--perl-regexp\b)/, 'grep 使用 GNU 正则参数', '改用 POSIX ERE 或语言正则 API'],
  ['MAC_GNU_STAT_FIND', 1, /\b(?:stat\s+[^|;&]*?(?:-c\b|--format\b)|find\s+[^|;&]*?-(?:printf|regextype|delete-depth)\b|xargs\s+[^|;&]*?-r\b|head\s+[^|;&]*?-n\s*-|tar\s+[^|;&]*?--transform\b|cp\s+[^|;&]*?--parents\b)/, 'stat/find/xargs/head/tar/cp 使用 GNU 参数', '改用 BSD/GNU 通用参数或跨系统 API'],
  ['MAC_BASH32_SYNTAX', 1, /\bdeclare\s+-[A-Za-z]*[An]\b|\b(?:mapfile|readarray|coproc)\b|\$\{[A-Za-z_]\w*(?:\^\^|,,)\}|\|&/, '脚本使用 Bash 4 以上语法', '使用 Bash 3.2 兼容语法或声明新版本依赖', 'shell'],
  ['MAC_LINUX_PROC_SYS', 1, /["'\x60]\/(?:proc|sys)(?:\/|["'\x60])/, '读取 Linux 专用虚拟文件系统', '按平台使用系统信息 API'],
  ['MAC_HOMEBREW_PREFIX', 2, /\/(?:opt\/homebrew|usr\/local\/(?:Homebrew|Cellar))(?=\/|[^\w]|$)/, '写死了 Homebrew 安装前缀', '通过 brew prefix 查询当前前缀'],
  ['MAC_TMP_SYMLINK', 3, /(?:realpath|readlink)\b[^|;]*\/tmp\b|(?:startsWith|startswith)\(\s*['"]\/tmp\//, '假定临时目录的符号链接解析结果固定', '统一解析真实路径后再比较'],
  ['LINUX_DASH_BASHISM', 1, /(?:^|[\s;])\[\[|\b(?:source|declare|mapfile|readarray|function)\s+|(?:^|\s)\w+=\([^)]*\)|\$\{[^}]+\[[^}]+\]\}|<<<|(?:^|[\s;])(?:<|>)\(/, 'POSIX sh 脚本含 Bash 语法', '使用 POSIX 语法或声明 Bash shebang', 'dash'],
  ['LINUX_MAC_ONLY_CMD', 1, /(?:^|[;&|]\s*|[("' ])(?:pbcopy|pbpaste|osascript|sw_vers|hdiutil|defaults\s+(?:read|write)|xcodebuild|open\s+-a)(?=[\s"')]|$)/, '调用 macOS 专用命令', '提供 Linux 分支或跨系统替代命令'],
  ['LINUX_WIN_ONLY_API', 1, /\b(?:import\s+(?:winreg|ctypes\.windll)|from\s+winreg\b|ctypes\.windll|WScript\.Shell|reg(?:\.exe)?\s+(?:query|add|delete)|(?:cmd|powershell)\.exe)\b/i, '调用 Windows 专用 API', '按平台分支或使用跨系统接口'],
  ['LINUX_GUI_HEADLESS', 2, /(?:^|[;&|]\s*|["'])\s*(?:xdg-open|xclip|xsel|notify-send|zenity)\b|\b(?:tkinter\.Tk|webbrowser\.open)\s*\(/, 'GUI 调用依赖桌面会话', '检测桌面环境并提供无界面路径'],
  ['LINUX_HARDCODED_CONFIG_DIR', 3, /["'\x60](?:\/home\/[^/"'\s]+\/\.(?:config|local)|~\/\.config|\/etc\/)[^"'\x60]*/, '写死了 Linux 配置目录', '使用 XDG 环境变量和平台默认目录'],
];

const capability = new Set(['WIN_POSIX_FORK', 'MAC_LINUX_PROC_SYS', 'LINUX_MAC_ONLY_CMD', 'LINUX_WIN_ONLY_API']);
const ruleOs = id => ({ WIN: 'windows', MAC: 'macos', LINUX: 'linux' })[id.split('_')[0]];
const imports = /\b(?:import\s*(?:\(\s*)?|require\s*\(\s*|(?:import|export)\s+[^;]*?\bfrom\s*)["'](\.{1,2}\/[^"']+)["']/g;

function checkPathCase(absPath, baseDir, namesByDir) {
  const relToBase = baseDir ? path.relative(baseDir, absPath) : '';
  const withinBase = Boolean(baseDir && relToBase && relToBase !== '..' &&
    !relToBase.startsWith('..' + path.sep) && !path.isAbsolute(relToBase));
  let current = withinBase ? baseDir : path.parse(absPath).root;
  const relParts = (withinBase ? relToBase : path.relative(current, absPath)).split(path.sep).filter(Boolean);
  let exact = true;
  for (const part of relParts) {
    if (!namesByDir.has(current)) {
      try {
        namesByDir.set(current, fs.readdirSync(current));
      } catch {
        namesByDir.set(current, []);
      }
    }
    const names = namesByDir.get(current);
    const name = names.includes(part) ? part : names.find(candidate => candidate.toLowerCase() === part.toLowerCase());
    if (!name) return null;
    exact &&= name === part;
    current = path.join(current, name);
  }
  try {
    return fs.statSync(current).isFile() ? exact : null;
  } catch {
    return null;
  }
}

function hasImportCaseMismatch(file, target, baseDir, namesByDir) {
  const resolved = path.resolve(path.dirname(file.absPath), target.split(/[?#]/)[0]);
  const extensions = ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.mts', '.cts', '.json'];
  const candidates = [resolved];
  if (!path.extname(resolved)) {
    candidates.push(...extensions.map(ext => resolved + ext), ...extensions.map(ext => path.join(resolved, 'index' + ext)));
  } else if (/\.[cm]?js$/.test(resolved)) {
    candidates.push(resolved.replace(/\.([cm]?)js$/, '.$1ts'));
  }
  const matches = candidates.map(candidate => checkPathCase(candidate, baseDir, namesByDir));
  return matches.includes(false) && !matches.includes(true);
}

export function scanOsRules(rootDir, walkResult, recon, opts = {}) {
  const targetOs = new Set(opts.targetOs ?? platforms);
  const ignoreCfg = opts.ignoreCfg ?? walkResult.ignoreCfg;
  const findings = [];
  const { files, dirs } = walkResult;
  const bins = new Set(recon?.entrypoints?.bins ?? []);
  const namesByDir = new Map();
  const caseNames = new Map();
  const shellFile = files.find(file => file.ext === '.sh');

  function emit(file, ruleId, rank, title, recommendation, { line = null, evidence = file,
    ignored = new Set(), guard, rootCause = title, osOverride } = {}) {
    const platform = ruleOs(ruleId);
    const os = (osOverride ?? (platform ? [platform] : platforms)).filter(item => targetOs.has(item));
    if (!os.length || ignored.has(ruleId) || ignored.has('*') || isRuleSuppressed(ignoreCfg, ruleId, file)) return;
    if (ruleId !== 'WIN_PS_ENCODING' && platform && guard?.guarded && guard.reachableOs?.size &&
        !guard.reachableOs.has(platform)) return;
    const isTestOrDoc = isTestOrDocPath(file);
    const severity = isTestOrDoc ? downgradeForTestDoc(levels[rank]) : levels[rank];
    const category = { windows: 'OS_WIN', macos: 'OS_MAC', linux: 'OS_LINUX' }[platform] ?? 'BUG';
    findings.push(makeFinding({ ruleId, severity, category, os, title, file, line, evidence, rootCause,
      recommendation, status: capability.has(ruleId) ? 'CAPABILITY_BLOCKER' : 'STATIC_DEFECT', isTestOrDoc }));
  }

  for (const relative of [...dirs, ...files.map(file => file.relPosix)]) {
    const component = path.posix.basename(relative);
    const lower = relative.toLowerCase();
    const previous = caseNames.get(lower);
    if (previous && previous !== relative) emit(relative, 'WIN_CASE_COLLISION', 0,
      '路径仅大小写不同', '将冲突路径改为不同名称', { evidence: previous + ' / ' + relative });
    else caseNames.set(lower, relative);
    if (winNames.test(component)) emit(relative, 'WIN_RESERVED_NAME', 1,
      '路径使用 Windows 保留名称', '重命名该路径');
    if (illegalName.test(component)) emit(relative, 'WIN_ILLEGAL_CHAR', 1,
      '路径包含 Windows 禁用字符', '替换禁用字符与末尾空格或点');
    if (relative.length > 200) emit(relative, 'WIN_MAX_PATH', 2, '相对路径过长', '缩短目录或文件名称');
    if (relative !== relative.normalize('NFC')) emit(relative, 'MAC_UNICODE_NFD_PATH', 2,
      '路径含分解形式 Unicode', '将路径名称统一为 NFC');
  }
  if (shellFile && !fs.existsSync(path.resolve(rootDir, '.gitattributes'))) {
    emit(shellFile.relPosix, 'WIN_MISSING_GITATTRIBUTES', 3, 'Shell 文件缺少换行配置', '通过 .gitattributes 固定 LF');
  }

  for (const file of files) {
    const relative = file.relPosix;
    if (file.isBrokenSymlink) emit(relative, 'BUG_BROKEN_SYMLINK', 1,
      '符号链接目标缺失', '修复符号链接或补齐目标');
    if (file.isSymlink || file.gitMode === '120000') {
      emit(relative, 'WIN_SYMLINK', 2, '符号链接依赖 Windows 权限', '使用普通文件或提供回退逻辑');
      continue;
    }
    const input = safeReadText(file.absPath);
    if (!input.ok || input.isBinary) continue;
    const lines = input.text.split(/\r\n|\n|\r/);
    const shebang = lines[0].startsWith('#!');
    const shell = shebang || /\.(?:sh|bash|zsh)$/.test(file.ext);
    const dash = /^#!\s*(?:\/bin\/sh|\/usr\/bin\/env\s+sh)(?:\s|$)/.test(lines[0]);
    const ignoredFirst = parseInlineIgnores(lines[0]);
    if (shebang && /^(?:\uFEFF)?[^\r\n]*\r\n/.test(input.text)) {
      emit(relative, 'WIN_CRLF_SHEBANG', 0, 'Shebang 使用 CRLF 换行', '将脚本换行固定为 LF',
        { line: 1, evidence: lines[0], ignored: ignoredFirst, osOverride: ['linux', 'macos', 'windows'] });
    }
    if ((bins.has(relative) || (file.ext === '.sh' && shebang)) &&
        !(file.gitMode ? file.gitMode === '100755' : file.fsMode & 0o111)) {
      emit(relative, 'LINUX_EXEC_BIT_MISSING', 1, '入口文件缺少执行位', '为入口文件设置执行位并提交 Git 模式',
        { line: shebang ? 1 : null, ignored: ignoredFirst });
    }
    if (file.ext === '.ps1' && !input.hasBom && /[^\x00-\x7f]/.test(input.text)) {
      emit(relative, 'WIN_PS_ENCODING', 2, 'PowerShell 脚本含非 ASCII 字符且缺少 BOM',
        '为 Windows PowerShell 脚本使用 UTF-8 BOM');
    }
    if (file.name === 'package.json') {
      const { data } = readJsonSafe(file.absPath);
      for (const [script, command] of Object.entries(data?.scripts ?? {})) {
        if (typeof command !== 'string') continue;
        const index = lines.findIndex(line => line.includes(JSON.stringify(script)));
        const detail = { line: index < 0 ? null : index + 1, evidence: command,
          ignored: parseInlineIgnores(lines[index], lines[index - 1]) };
        if (/(?:^|[;&|]\s*)[A-Za-z_]\w*=/.test(command)) emit(relative, 'WIN_NPM_SCRIPT_ENV_PREFIX', 1,
          'npm script 使用 POSIX 环境变量前缀', '通过 Node.js 或跨系统工具设置环境变量', detail);
        if (npmUnixCmd.test(command)) emit(relative, 'WIN_NPM_SCRIPT_UNIX_CMD', 1,
          'npm script 调用 Unix 命令', '使用跨系统命令或 Node.js API', detail);
      }
    }
    if (!sourceExt.test(file.ext) && !shell && !['Dockerfile', 'Makefile'].includes(file.name)) continue;
    let inComment = false;
    for (const [idx, original] of lines.entries()) {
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
      if (!line || /^(?:\/\/|#(?!\!)|\*|<!--)/.test(line) ||
          /^(?:\[\s*['"](?:WIN|MAC|LINUX)_|(?:export\s+)?const\s+\w+\s*=\s*(?:\/|new RegExp\b))/.test(line)) continue;
      const guard = detectPlatformGuard(lines, idx, relative);
      const detail = { line: idx + 1, evidence: line, guard, ignored: parseInlineIgnores(original, lines[idx - 1]) };
      if (jsExt.test(file.ext)) for (const match of line.matchAll(imports)) {
        if (hasImportCaseMismatch(file, match[1], walkResult.rootDir ?? path.resolve(rootDir), namesByDir)) emit(relative, 'LINUX_IMPORT_CASE', 0,
          '导入路径大小写不匹配', '使用文件系统中的准确名称', { ...detail, evidence: match[1] });
      }
      for (const [id, severity, pattern, title, recommendation, kind] of codeRules) {
        if (kind === 'shell' && !shell || kind === 'dash' && !dash ||
            kind?.startsWith('.') && kind !== file.ext ||
            kind === 'fork' && jsExt.test(file.ext)) continue;
        if (!pattern.test(line)) continue;
        if (id === 'WIN_NODE_SPAWN_CMD' && guard.guarded && guard.reachableOs.has('windows') &&
            [...line.matchAll(new RegExp(pattern, 'g'))].every(([, extension]) => extension)) continue;
        emit(relative, id, severity, title, recommendation, detail);
      }
    }
  }
  return findings;
}
