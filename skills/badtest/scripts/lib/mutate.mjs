import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { walkRepo } from './fs-walk.mjs';
import { isRelativeCommand, parseVerifyCommand } from './preflight.mjs';
import { copySandboxSource } from './sandbox.mjs';
import { buildIsolatedEnv, isTestOrDocPath, makeFinding, readJsonSafe } from './utils.mjs';

const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const boundaries = { '>=': '>', '>': '>=', '<=': '<', '<': '<=' };
const jsMutations = { ...boundaries, '===': '!==', '!==': '===', '&&': '||', '||': '&&',
  true: 'false', false: 'true' };
const pythonMutations = { ...boundaries, '==': '!=', '!=': '==', and: 'or', or: 'and',
  True: 'False', False: 'True' };
const boundary = /(?<![<>=])[<>]=?(?![<>=])/;
const jsOperator = new RegExp(/===|!==|&&(?!=)|\|\|(?![=])|(?<=\breturn )\b(?:true|false)\b/.source + '|' + boundary.source);
const pythonOperator = new RegExp(/==|!=|(?<= )(?:and|or)(?= )|(?<=\breturn )\b(?:True|False)\b/.source + '|' + boundary.source);

// Mask strings and comments while retaining source offsets and multiline state.
function maskLine(line, python, state) {
  let masked = '';
  for (let index = 0; index < line.length;) {
    const char = line[index];
    const next = line[index + 1];
    let width = 1;
    if (state.end) {
      if (char === '\\' && next && state.end !== '*/') width = 2;
      else if (line.startsWith(state.end, index)) {
        width = state.end.length;
        state.end = '';
      }
    } else if ((python && char === '#') || (!python && char === '/' && next === '/')) {
      return masked.padEnd(line.length);
    } else if (!python && char === '/' && next === '*') {
      state.end = '*/';
      width = 2;
    } else if (char === '"' || char === "'" || (!python && char === '`')) {
      state.end = python && line.startsWith(char.repeat(3), index) ? char.repeat(3) : char;
      width = state.end.length;
    } else {
      masked += char;
      index++;
      continue;
    }
    masked += ' '.repeat(width);
    index += width;
  }
  if ((state.end === '"' || state.end === "'") && !line.endsWith('\\')) state.end = '';
  return masked;
}

export function findMutants(copyDir, walkResult, maxMutants = 5) {
  const mutants = [];
  const files = walkResult.files.map(({ relPosix }) => relPosix).sort();
  for (const file of files) {
    if (mutants.length >= maxMutants) break;
    if (isTestOrDocPath(file) || !/\.(?:[cm]?[jt]s|py)$/i.test(file)) continue;
    const absolute = path.join(copyDir, file);
    if (!fs.statSync(absolute, { throwIfNoEntry: false })?.isFile()) continue;
    const python = /\.py$/i.test(file);
    const operators = python ? pythonOperator : jsOperator;
    const replacements = python ? pythonMutations : jsMutations;
    const state = { end: '' };
    const lines = fs.readFileSync(absolute, 'utf8').split(/\r\n|\n|\r/);
    for (let index = 0, inFile = 0; index < lines.length && inFile < 2 && mutants.length < maxMutants; index++) {
      const original = lines[index];
      const code = maskLine(original, python, state);
      if (/^\s*(?:import|export|from)\b/.test(code)) continue;
      const match = operators.exec(code);
      if (!match) continue;
      const [operator] = match;
      const mutated = original.slice(0, match.index) + replacements[operator] + original.slice(match.index + operator.length);
      mutants.push({ file, line: index + 1, original, mutated });
      inFile++;
    }
  }
  return mutants;
}

function runTest(command, copy, env, timeoutMs) {
  let [binary, ...args] = command;
  let windowsVerbatimArguments = false;
  if (isRelativeCommand(binary)) binary = path.resolve(copy, binary);
  if (process.platform === 'win32' && /^npm(?:\.cmd)?$/i.test(binary)) {
    // cmd.exe expands percent variables even inside quotes.
    if (args.some(arg => /["%\r\n]/.test(arg))) return false;
    const invocation = ['npm.cmd', ...args.map(arg => '"' + arg + '"')].join(' ');
    binary = env.ComSpec || 'cmd.exe';
    args = ['/d', '/s', '/v:off', '/c', '"' + invocation + '"'];
    windowsVerbatimArguments = true;
  }
  const result = spawnSync(binary, args, {
    cwd: copy, env, timeout: timeoutMs, killSignal: 'SIGKILL', stdio: 'ignore', windowsHide: true, windowsVerbatimArguments,
  });
  return result.status === 0 && !result.error;
}

export async function runMutationCheck(rootDir, recon, opts = {}) {
  const empty = { hostOs, executed: false, total: 0, killed: 0, survived: 0, score: null, mutants: [], findings: [] };
  if (opts.noExec) return { ...empty, skipped: true, reason: '已指定 --no-exec' };
  const configured = opts.verifyCmd ?? recon.projectConfig?.data?.testCmd;
  const pytest = recon.entrypoints?.pythonTests?.length ? recon.tooling?.pytestCmd : undefined;
  const packageTest = configured == null && pytest == null &&
    readJsonSafe(path.join(rootDir, 'package.json')).data?.scripts?.test;
  const command = parseVerifyCommand(configured ?? pytest ?? (packageTest ? ['npm', 'test'] : undefined));
  if (!command[0]) {
    const reason = '未找到可用的测试命令，请通过 --verify-cmd 或 .badtest.json testCmd 指定';
    const finding = makeFinding({ ruleId: 'MUTATION_NO_TEST_CMD', severity: 'P2-Major', category: 'FOOLPROOF',
      status: 'CAPABILITY_BLOCKER', confidence: 'HIGH', os: [hostOs], title: '缺少变异测试入口', evidence: reason });
    return { ...empty, blocker: true, reason, findings: [finding] };
  }

  const maxMutants = opts.maxMutants ?? 5;
  const timeout = opts.timeoutMs ?? 60000;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-mutation-'));
  try {
    const copy = path.join(tempDir, 'source');
    copySandboxSource(rootDir, copy);
    const env = { ...buildIsolatedEnv(tempDir, opts.allowEnv), PYTHONDONTWRITEBYTECODE: '1' };
    if (!runTest(command, copy, env, timeout)) {
      return { ...empty, executed: true, baselinePassed: false, reason: '基线测试未通过，跳过变异测试' };
    }
    const mutants = findMutants(copy, walkRepo(copy), maxMutants);
    const findings = [];
    for (const mutant of mutants) {
      const { file, line, original, mutated } = mutant;
      const absolute = path.join(copy, file);
      const content = fs.readFileSync(absolute, 'utf8');
      const lines = content.split(/(\r\n|\n|\r)/);
      lines[(line - 1) * 2] = mutated;
      try {
        fs.writeFileSync(absolute, lines.join(''));
        mutant.status = runTest(command, copy, env, timeout) ? 'SURVIVED' : 'KILLED';
      } finally {
        fs.writeFileSync(absolute, content);
      }
      if (mutant.status === 'SURVIVED') {
        findings.push(makeFinding({ ruleId: 'MUTATION_SURVIVED', severity: 'P2-Major', category: 'FOOLPROOF',
          status: 'VERIFIED_FAIL', confidence: 'HIGH', os: [hostOs], title: '测试未捕获行为变异', file, line,
          evidence: original.trim() + ' -> ' + mutated.trim(), repro: 'badtest mutate . --max-mutants ' + maxMutants,
          recommendation: '补充针对该分支边界条件的断言测试' }));
      }
    }
    const total = mutants.length;
    const survived = findings.length;
    const killed = total - survived;
    return { hostOs, executed: true, baselinePassed: true, total, killed, survived,
      score: total ? Math.round((killed / total) * 100) : null, mutants, findings };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}
