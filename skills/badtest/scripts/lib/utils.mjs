import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

export const toPosix = value => value.replaceAll('\\', '/');

export const envNamePattern = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function buildIsolatedEnv(baseDir, allowEnv = []) {
  const safeKeys = ['PATH', 'Path', 'SystemRoot', 'PATHEXT', 'ComSpec', 'WINDIR', 'OS', 'SystemDrive',
    'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'TZ',
    'VIRTUAL_ENV', 'CONDA_PREFIX', 'PYTHONIOENCODING', 'SSL_CERT_FILE', 'SSL_CERT_DIR'];
  const directories = {
    HOME: 'home', USERPROFILE: 'home', XDG_CONFIG_HOME: 'config',
    APPDATA: 'appdata', LOCALAPPDATA: 'localappdata', TMPDIR: 'tmp', TEMP: 'tmp', TMP: 'tmp',
  };
  const env = Object.create(null);
  for (const name of new Set([...safeKeys, ...allowEnv])) {
    if (typeof name !== 'string' || !envNamePattern.test(name)) continue;
    const directoryKey = process.platform === 'win32' ? name.toUpperCase() : name;
    if (!Object.hasOwn(directories, directoryKey) && process.env[name] !== undefined) env[name] = process.env[name];
  }
  for (const [name, directory] of Object.entries(directories)) {
    env[name] = path.resolve(baseDir, directory);
    fs.mkdirSync(env[name], { recursive: true });
  }
  return env;
}

export function safeReadText(absPath, maxBytes = 1048576) {
  const result = { ok: false, text: '', truncated: false, isBinary: false, hasBom: false, eol: 'none' };
  let fd;
  try {
    if (!fs.statSync(absPath).isFile()) return result;
    fd = fs.openSync(absPath, 'r');
    const size = fs.fstatSync(fd).size;
    const buffer = Buffer.alloc(Math.min(size, Math.max(8192, maxBytes)));
    let bytes = 0;
    while (bytes < buffer.length) {
      const count = fs.readSync(fd, buffer, bytes, buffer.length - bytes, null);
      if (!count) break;
      bytes += count;
    }
    result.ok = true;
    result.truncated = size > maxBytes;
    result.isBinary = buffer.subarray(0, Math.min(bytes, 8192)).includes(0);
    result.hasBom = bytes >= 3 && buffer[0] === 239 && buffer[1] === 187 && buffer[2] === 191;
    if (!result.isBinary) {
      result.text = buffer.subarray(0, Math.min(bytes, maxBytes)).toString('utf8').replace(/^\uFEFF/, '');
      const endings = new Set(result.text.match(/\r\n|\n|\r/g));
      if (endings.size > 1) result.eol = 'mixed';
      else result.eol = { '\r\n': 'crlf', '\n': 'lf', '\r': 'cr' }[[...endings][0]] ?? 'none';
    }
  } catch {
    return result;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  return result;
}

export function readJsonSafe(absPath, maxBytes = 8 * 1024 * 1024) {
  const { strict = false, input = safeReadText(absPath, typeof maxBytes === 'number' ? maxBytes : 8 * 1024 * 1024) } =
    typeof maxBytes === 'number' ? {} : maxBytes;
  const truncated = Boolean(input.truncated);
  try {
    if (!input.ok || input.isBinary || truncated) throw new Error('无法读取完整 JSON 文件');
    try {
      const data = JSON.parse(strict && input.hasBom ? '\uFEFF' + input.text : input.text);
      return { ok: true, data, error: null, truncated };
    } catch (error) {
      if (strict) throw error;
    }
    const withoutComments = input.text.replace(/"(?:\\[\s\S]|[^"\\])*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g,
      token => token.startsWith('"') ? token : token.replace(/[^\r\n]/g, ' '));
    const json = withoutComments.replace(/"(?:\\[\s\S]|[^"\\])*"|,(?=\s*[}\]])/g,
      token => token === ',' ? '' : token);
    return { ok: true, data: JSON.parse(json), error: null, truncated };
  } catch (error) {
    return { ok: false, data: null, error: error.message, truncated };
  }
}

export function parseInlineIgnores(line = '', prevLine = '') {
  const ignored = new Set();
  for (const [text, directive] of [[line, /\bbadtest-ignore:\s*/], [prevLine, /\bbadtest-ignore-next-line:\s*/]]) {
    const match = directive.exec(text);
    const ids = match && /^[\w*]+(?:\s*,\s*[\w*]+)*/.exec(text.slice(match.index + match[0].length));
    if (ids) for (const id of ids[0].split(',')) ignored.add(id.trim());
  }
  return ignored;
}

export function makeFinding(fields) {
  const { ruleId, severity, category, confidence = 'HIGH', status = 'STATIC_DEFECT',
    os = [], title, file, line = null, evidence, rootCause, recommendation } = fields;
  return { id: fields.id || '', ruleId, severity, category, confidence, status, os, title, file, line,
    evidence, repro: fields.repro || '', rootCause, recommendation, isTestOrDoc: Boolean(fields.isTestOrDoc) };
}

export function runCmdSync(cmd, args = [], opts = {}) {
  try {
    const { status, signal, stdout, stderr, error } = spawnSync(cmd, args,
      { ...opts, shell: opts.shell ?? false, timeout: opts.timeout ?? 15000, encoding: 'utf8' });
    return { ok: status === 0 && !error, status, signal, stdout: stdout ?? '', stderr: stderr ?? '',
      timedOut: error?.code === 'ETIMEDOUT', error: error ?? null };
  } catch (error) {
    return { ok: false, status: null, signal: null, stdout: '', stderr: '', timedOut: false, error };
  }
}

export function commandExists(name) {
  const windows = process.platform === 'win32';
  const extensions = windows ? (process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(path.delimiter) : [''];
  const candidates = windows && path.extname(name) ? [''] : extensions;
  const dirs = (process.env.PATH || process.env.Path || '').split(path.delimiter);
  for (const dir of dirs) {
    for (const extension of candidates) {
      try {
        const executable = path.join(dir.replace(/^"|"$/g, '') || '.', name + extension);
        if (!fs.statSync(executable).isFile()) continue;
        fs.accessSync(executable, windows ? fs.constants.F_OK : fs.constants.X_OK);
        return true;
      } catch {
        continue;
      }
    }
  }
  return false;
}

export const isTestOrDocPath = relPosix =>
  /(^|\/)(test|tests|__tests__|fixtures|examples|docs|mocks)\/|\.(test|spec)\.[^/]+$|\.md$/i.test(relPosix);

const severities = ['P0-Blocker', 'P1-Critical', 'P2-Major', 'P3-Minor'];
export const downgradeForTestDoc = severity => severity === severities[0] ? severities[2] : severities[3];

export function clampLine(line, max = Number.MAX_SAFE_INTEGER) {
  return Number.isFinite(line) && max >= 1 ? Math.min(Math.max(1, Math.trunc(line)), max) : null;
}

export function detectPlatformGuard(lines, lineIdx, relPosix) {
  const targets = new Set();
  const reachableOs = new Set(['macos', 'windows', 'linux']);
  const applyGuard = (value, negated = false) => {
    const specified = new Set();
    if (/win32|windows|_win32|\bnt\b|mingw|msys|\.ps1\b/i.test(value)) specified.add('windows');
    if (/darwin|macos|__apple__|\bmac\b/i.test(value)) specified.add('macos');
    if (/linux/i.test(value)) specified.add('linux');
    if (/\bunix\b|\bposix\b/i.test(value)) {
      specified.add('macos');
      specified.add('linux');
    }
    for (const os of specified) targets.add(os);
    if (specified.size) {
      for (const os of reachableOs) {
        if (specified.has(os) === negated) reachableOs.delete(os);
      }
    }
  };
  const hint = /_(?:windows|darwin|linux)\.|\.win32\.|\.ps1$/i.exec(relPosix);
  if (hint) applyGuard(hint[0]);
  let guarded = Boolean(hint);
  const guard = /process\.platform\b|\bos\.platform\s*\(|sys\.platform\b|platform\.system\s*\(|\bos\.name\b|#\[cfg\s*\(|runtime\.GOOS\b|\/\/go:build\b|\buname\b|\bOSTYPE\b|^\s*#\s*if(?:n?def)?\b.*(?:_WIN32|__APPLE__|__linux__)/;
  const negation = /!==?|not\s+in\b|!\s*(?:process\.platform|os\.platform|sys\.platform|runtime\.GOOS)|(?<!\w)!\s*\[|#\s*ifndef\b|#\[cfg\s*\(\s*not\s*\(/;
  const python = /\.pyw?$/i.test(relPosix);
  const shell = /\.(?:sh|bash|zsh)$/i.test(relPosix) || /^#!.*\b(?:sh|bash|zsh)\b/.test(lines[0] ?? '');
  const indent = value => value.match(/^\s*/)[0].replace(/\t/g, '        ').length;
  const targetIndent = python ? indent(lines[lineIdx] ?? '') : 0;
  let depth = 0;
  let ifDepth = 0;
  let caseDepth = 0;
  let preprocessorDepth = 0;
  for (let i = lineIdx; i >= Math.max(0, lineIdx - 25); i--) {
    const line = lines[i] ?? '';
    if (/^\s*(?:\/\/(?!go:build)|\/\*|\*|#(?!\[cfg|\s*if(?:n?def)?\b|\s*endif\b))/.test(line)) continue;
    const guardText = python ? line.replace(/:\s+.*$/, '') :
      shell ? line.replace(/;\s*then\b.*$/, '') : line.replace(/\{.*$/, '');
    const matchesGuard = guard.test(guardText);
    const sameLine = i === lineIdx;
    const code = line.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60|\/\*.*?\*\/|\/\/.*$/g, '');
    let enclosing = false;
    if (!shell && !python && /^\s*#\s*(?:if(?:n?def)?|endif)\b/.test(line)) {
      if (/^\s*#\s*endif\b/.test(line)) preprocessorDepth++;
      else if (preprocessorDepth) preprocessorDepth--;
      else enclosing = true;
    } else if (python) {
      enclosing = /^\s*(?:if|elif)\b/.test(code) && indent(line) < targetIndent;
    } else if (shell) {
      const tokens = [...code.matchAll(/(?:^|[;&|])\s*(if|fi|case|esac|elif)\b/g)].reverse();
      for (const [, token] of tokens) {
        if (token === 'fi') ifDepth++;
        else if (token === 'esac') caseDepth++;
        else if (token === 'if' && ifDepth) ifDepth--;
        else if (token === 'case' && caseDepth) caseDepth--;
        else if (!sameLine) enclosing = token === 'case' || token === 'if' || !ifDepth;
      }
    } else {
      for (let j = code.length - 1; j >= 0; j--) {
        if (code[j] === '}') depth++;
        if (code[j] === '{') {
          if (depth) depth--;
          else if (!sameLine) enclosing = true;
        }
      }
      enclosing ||= i === lineIdx - 1 &&
        (/^\s*(?:#\[cfg\s*\(|\/\/go:build\b)/.test(line) || (!/[{}]/.test(code) && /^\s*if\b/.test(code)));
    }
    if (!matchesGuard || (!sameLine && !enclosing)) continue;
    guarded = true;
    applyGuard(guardText, negation.test(guardText));
  }
  return { guarded, targets, reachableOs };
}

export function maskSecret(str) {
  const chars = [...String(str)];
  if (chars.length <= 6) return '***';
  return chars.slice(0, 4).join('') + '***' + chars.slice(-2).join('');
}
