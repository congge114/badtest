import fs from 'node:fs';
import path from 'node:path';
import { runCmdSync, safeReadText } from './utils.mjs';

const skippedDirs = new Set([
  '.git', 'node_modules', 'dist', 'build', 'out', 'target', 'vendor', '.venv', 'venv',
  '__pycache__', '.next', '.nuxt', '.cache', 'coverage', '.badtest-out',
]);

function compileGlob(glob) {
  const anchored = glob.startsWith('/');
  const directory = glob.endsWith('/');
  const pattern = glob.replace(/^\/|\/$/g, '');
  const prefix = anchored || pattern.includes('/') ? '^' : '(?:^|/)';
  const body = pattern.replace(/\*\*\/|\*\*|\*|\?|[.()+^$|{}\[\]\\]/g, token => {
    if (token === '**/') return '(?:.*/)?';
    if (token === '**') return '.*';
    if (token === '*') return '[^/]*';
    if (token === '?') return '[^/]';
    return '\\' + token;
  });
  const exact = new RegExp(prefix + body + '$');
  const descendant = directory && new RegExp(prefix + body + '/');
  return (relPosix, isDirectory = false) =>
    (exact.test(relPosix) && (!directory || isDirectory)) || Boolean(descendant && descendant.test(relPosix));
}

function ignoreLines(rootDir, name) {
  return safeReadText(path.join(rootDir, name)).text.split(/\r\n|\n|\r/)
    .map(line => line.trim()).filter(line => line && !line.startsWith('#'));
}

export function loadBadtestIgnore(rootDir) {
  const pathMatchers = [];
  const ruleSuppressions = new Map();
  for (const line of ignoreLines(rootDir, '.badtestignore')) {
    const rule = /^rule:([^:]+):(.+)$/.exec(line);
    if (!rule) {
      pathMatchers.push(compileGlob(line));
      continue;
    }
    const [, ruleId, glob] = rule;
    if (!ruleSuppressions.has(ruleId)) ruleSuppressions.set(ruleId, []);
    ruleSuppressions.get(ruleId).push(compileGlob(glob));
  }
  return { pathMatchers, ruleSuppressions };
}

export function isRuleSuppressed(ignoreCfg, ruleId, relPosix) {
  const rules = ignoreCfg?.ruleSuppressions;
  return Boolean(rules?.get(ruleId)?.some(match => match(relPosix)) ||
    rules?.get('*')?.some(match => match(relPosix)));
}

export function walkRepo(rootDir, opts = {}) {
  rootDir = path.resolve(rootDir);
  const ignoreCfg = loadBadtestIgnore(rootDir);
  const gitIgnore = ignoreLines(rootDir, '.gitignore').map(line => ({
    include: line.startsWith('!'),
    matches: compileGlob(line.replace(/^!/, '').replace(/^\\([!#])/, '$1')),
  }));
  const isGitRepo = fs.existsSync(path.join(rootDir, '.git'));
  const gitModes = new Map();
  if (isGitRepo) {
    const index = runCmdSync('git', ['ls-files', '-s', '-z'], { cwd: rootDir, maxBuffer: 16 * 1024 * 1024 });
    if (index.ok) for (const entry of index.stdout.split('\0')) {
      const match = /^(100644|100755|120000) [a-f0-9]+ \d\t([\s\S]+)$/.exec(entry);
      if (match) gitModes.set(match[2], match[1]);
    }
  }
  const trackedDirs = new Set();
  for (const file of gitModes.keys()) {
    for (let end = file.lastIndexOf('/'); end > 0; end = file.lastIndexOf('/', end - 1)) {
      const dir = file.slice(0, end);
      if (trackedDirs.has(dir)) break;
      trackedDirs.add(dir);
    }
  }
  const files = [];
  const dirs = [];
  const dirEntriesMap = new Map();
  let skippedCount = 0;
  const maxFiles = opts.maxFiles ?? 5000;

  function visit(dirPath, dirPosix) {
    let names;
    try {
      names = fs.readdirSync(dirPath).sort();
    } catch {
      skippedCount++;
      return;
    }
    dirEntriesMap.set(dirPosix, new Set(names));
    for (const name of names) {
      const absPath = path.join(dirPath, name);
      const relPath = path.relative(rootDir, absPath);
      const relPosix = relPath.split(path.sep).join('/');
      let stat;
      try {
        stat = fs.lstatSync(absPath);
      } catch {
        skippedCount++;
        continue;
      }
      const isDirectory = stat.isDirectory();
      const gitRule = gitIgnore.filter(rule => rule.matches(relPosix, isDirectory)).at(-1);
      if (name === '.git' || (isDirectory && skippedDirs.has(name)) || files.length >= maxFiles ||
          (gitRule && !gitRule.include && !gitModes.has(relPosix) && !(isDirectory && trackedDirs.has(relPosix))) ||
          ignoreCfg.pathMatchers.some(matches => matches(relPosix, isDirectory))) {
        skippedCount++;
        continue;
      }
      if (isDirectory) {
        dirs.push(relPosix);
        visit(absPath, relPosix);
        continue;
      }
      const isSymlink = stat.isSymbolicLink();
      if (!isSymlink && !stat.isFile()) {
        skippedCount++;
        continue;
      }
      let symlinkTarget = null;
      let isBrokenSymlink = false;
      if (isSymlink) {
        try {
          symlinkTarget = fs.readlinkSync(absPath);
          fs.statSync(absPath);
        } catch {
          isBrokenSymlink = true;
        }
      }
      files.push({ absPath, relPath, relPosix, name, dirPosix, ext: path.extname(name).toLowerCase(),
        size: stat.size, isSymlink, symlinkTarget, isBrokenSymlink, fsMode: stat.mode,
        gitMode: gitModes.get(relPosix) ?? null });
    }
  }

  visit(rootDir, '');
  return { rootDir, isGitRepo, files, dirs, skippedCount, dirEntriesMap, ignoreCfg };
}
