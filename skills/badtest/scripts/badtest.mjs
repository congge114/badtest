#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractClaims } from './lib/claims.mjs';
import { tortureConfig } from './lib/config-torture.mjs';
import { loadBadtestIgnore, walkRepo } from './lib/fs-walk.mjs';
import { fuzzCli } from './lib/fuzz-cli.mjs';
import { fuzzHttp } from './lib/fuzz-http.mjs';
import { runLifecycle } from './lib/lifecycle.mjs';
import { runMutationCheck } from './lib/mutate.mjs';
import { isRelativeCommand, parseVerifyCommand, runPreflight } from './lib/preflight.mjs';
import { readProjectConfig, runRecon } from './lib/recon.mjs';
import { buildReportData, deduplicateFindings, normalizeSeverity, renderMarkdownReport, writeReports } from './lib/report.mjs';
import { scanOsRules } from './lib/rules-os.mjs';
import { scanReleaseRules } from './lib/rules-release.mjs';
import { runSandbox } from './lib/sandbox.mjs';
import { commandExists, envNamePattern } from './lib/utils.mjs';

const commands = ['recon', 'preflight', 'claims', 'scan', 'fuzz', 'fuzz-http', 'config-torture', 'lifecycle', 'sandbox', 'mutate', 'report', 'all'];
const systems = ['macos', 'windows', 'linux'];
const valueFlags = new Set(['mode', 'os', 'out', 'format', 'cmd', 'args', 'input', 'extra', 'timeout',
  'fail-on', 'verify-cmd', 'config-file', 'repeat', 'forensics-dir', 'allow-env', 'expect-write-key', 'url', 'routes', 'max-mutants']);
const hostOs = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] || 'linux';
const noExecReason = '已指定 --no-exec';
const booleanFlags = new Map([
  ['--help', 'help'], ['-h', 'help'], ['--version', 'version'], ['-v', 'version'],
  ['--container', 'container'], ['--keep-sandbox', 'keepSandbox'],
  ['--no-exec', 'noExec'], ['--allow-host-fuzz', 'allowHostFuzz'],
  ['--hostile-path', 'hostilePath'], ['--readonly-source', 'readonlySource'],
  ['--locale-tz', 'localeTz'], ['--case-sensitive', 'caseSensitive'], ['--hostile-env', 'hostileEnv'],
  ['--allow-graceful-reject', 'allow-graceful-reject'],
  ['--expect-write', 'expect-write'],
  ['--fuzz-files', 'fuzzFiles'], ['--crash-test', 'crashTest'], ['--crash-recovery', 'crashRecovery'],
  ['--mutate', 'mutate'],
]);

const help = `用法  badtest <子命令> [目录] [选项]

子命令
  recon      检测项目结构与工具
  preflight  预检项目配置与运行环境
  claims     提取功能声明
  scan       运行静态检查
  fuzz       测试 CLI 的参数与标准输入
  fuzz-http  测试本机回环 HTTP 服务的错误处理与并发
  config-torture  测试配置损坏、只读与并发保存
  lifecycle  重复运行启动命令并记录每轮结果
  sandbox    在临时副本中检查打包与语法
  mutate     在临时副本中抽查测试能否发现代码变异
  report     根据检查数据生成报告
  all        运行检查并生成报告

选项
  --mode quick|standard|nuclear
  --os macos,windows,linux
  --out <目录>
  --format json|md|both|summary
  --cmd <命令>  --args <逗号分隔的参数>
  --url <本机回环 URL>  --routes <逗号分隔的 HTTP 路径>
  --fuzz-files         使用真实文件测试 CLI
  --crash-test         强制终止进程并检查配置完整性
  --crash-recovery     强制终止进程并检查生命周期恢复
  --verify-cmd <命令>   在沙箱中运行指定的验证命令
  --max-mutants <1..20>  限制变异抽查数量（默认 5）
  --mutate             在 all 的 standard 或 nuclear 模式中运行变异抽查
  --config-file <路径>  逗号分隔的沙箱内相对配置路径
  --repeat <1..50>     重复运行启动命令（lifecycle 默认 5 轮）
  --allow-graceful-reject  配置恢复时允许带错误提示的非零退出
  --expect-write       要求并发保存实际更新配置
  --expect-write-key <模板>  逐实例核对并发写入，逗号分隔且每项包含 {id}
  --allow-env <变量>     允许子进程继承指定变量，逗号分隔
  --forensics-dir <目录>  保存超时进程的诊断
  --input <JSON 文件>  --extra <发现列表 JSON 文件>
  --container  --keep-sandbox  --timeout <毫秒>
  --hostile-path       使用带空格、中文与括号的沙箱路径
  --readonly-source    在只读源码树中重跑验证
  --locale-tz           使用两组区域设置与时区重跑验证
  --case-sensitive     检查大小写敏感的文件系统
  --hostile-env        启用 --hostile-path、--readonly-source 和 --locale-tz
  --no-exec            跳过本机 CLI、HTTP、配置、生命周期、变异、pytest 和验证命令
  --allow-host-fuzz    all 使用 --container 时允许本机 CLI 模糊测试
  --fail-on p0|p1|none
  --help, -h  --version, -v`;

function parseArgs(args) {
  const flags = {};
  const positional = [];
  let optionsEnabled = true;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (optionsEnabled && arg === '--') {
      optionsEnabled = false;
      continue;
    }
    if (!optionsEnabled || !arg.startsWith('-')) {
      positional.push(arg);
      continue;
    }
    if (booleanFlags.has(arg)) {
      flags[booleanFlags.get(arg)] = true;
      continue;
    }
    const name = arg.slice(2);
    if (!arg.startsWith('--') || !valueFlags.has(name)) throw new Error('未知选项 ' + JSON.stringify(arg) + '，请查看 --help。');
    const value = args[++index];
    if (!value || value.startsWith('--') || booleanFlags.has(value)) throw new Error(arg + ' 缺少参数值。');
    flags[name] = value;
  }

  const [command, directory = '.'] = positional;
  if (command !== undefined && !commands.includes(command)) {
    throw new Error('未知子命令 ' + JSON.stringify(command) + '，请查看 --help。');
  }
  if (positional.length > 2) throw new Error('只能指定一个目录，请查看 --help。');
  const { mode = 'standard', format = ['all', 'report'].includes(command) ? 'both' : 'json' } = flags;
  const hasExplicitOs = Boolean(flags.os);
  const targetOs = hasExplicitOs ? [...new Set(flags.os.split(','))] : systems;
  const failOn = flags['fail-on'] ?? 'none';
  const timeoutMs = flags.timeout === undefined ? undefined : Number(flags.timeout);
  const repeat = flags.repeat === undefined ? undefined : Number(flags.repeat);
  const maxMutants = flags['max-mutants'] === undefined ? undefined : Number(flags['max-mutants']);
  if (!['quick', 'standard', 'nuclear'].includes(mode)) throw new Error('--mode 必须是 quick、standard 或 nuclear。');
  if (targetOs.some((target) => !systems.includes(target))) throw new Error('--os 只能包含 macos、windows、linux，以逗号分隔。');
  if (!['json', 'md', 'both', 'summary'].includes(format)) throw new Error('--format 必须是 json、md、both 或 summary。');
  if (!['p0', 'p1', 'none'].includes(failOn)) throw new Error('--fail-on 必须是 p0、p1 或 none。');
  if (flags.timeout !== undefined && (!/^\d+$/.test(flags.timeout) || timeoutMs < 1 || timeoutMs > 2147483647)) {
    throw new Error('--timeout 必须是 1 到 2147483647 之间的整数毫秒数。');
  }
  if (flags.repeat !== undefined && (!/^\d+$/.test(flags.repeat) || repeat < 1 || repeat > 50)) {
    throw new Error('--repeat 必须是 1 到 50 之间的整数。');
  }
  if (maxMutants !== undefined && (!/^\d+$/.test(flags['max-mutants']) || maxMutants < 1 || maxMutants > 20)) {
    throw new Error('--max-mutants 必须是 1 到 20 之间的整数。');
  }
  if (!command && args.length && !flags.help && !flags.version) {
    throw new Error('请指定子命令，参见 --help。');
  }
  if (flags.args && !flags.cmd) throw new Error('--args 需要同时指定 --cmd。');
  if (!directory) throw new Error('目录不能为空。');
  const allowEnv = flags['allow-env']?.split(',').map(name => name.trim()) ?? [];
  if (allowEnv.some(name => !envNamePattern.test(name))) throw new Error('--allow-env 必须包含有效的环境变量名。');
  const expectWriteKeys = flags['expect-write-key']?.split(',').map(key => key.trim()) ?? [];
  if (expectWriteKeys.some(key => !key.includes('{id}'))) throw new Error('--expect-write-key 的每个模板必须包含 {id}。');
  return { ...flags, command, directory, mode, format, targetOs, hasExplicitOs, failOn, timeoutMs, repeat,
    allowEnv, expectWriteKeys, maxMutants };
}

function resolveCommandAndArgs(rootDir, cmd, rawArgs) {
  const resolveFile = (value) => {
    if (!value || value.startsWith('-') || path.isAbsolute(value)) return value;
    const candidate = path.resolve(rootDir, value);
    const relative = path.relative(rootDir, candidate);
    if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) return value;
    return fs.existsSync(candidate) && fs.statSync(candidate, { throwIfNoEntry: false })?.isFile() ? candidate : value;
  };
  return { cmd: resolveFile(cmd), args: rawArgs.map(resolveFile) };
}

function resolveEntrypoint(rootDir, options, configuredCommand) {
  const [cmd, ...args] = options.cmd ? [options.cmd, ...(options.args?.split(',') ?? [])] :
    parseVerifyCommand(configuredCommand);
  return cmd ? resolveCommandAndArgs(rootDir, cmd, args) : null;
}

function configEntrypoint(rootDir, recon, options) {
  if (options.cmd) return resolveEntrypoint(rootDir, options);
  const entry = resolveEntrypoint(rootDir, {}, recon.projectConfig?.data?.startCmd);
  if (entry && (path.isAbsolute(entry.cmd)
    ? fs.statSync(entry.cmd, { throwIfNoEntry: false })?.isFile()
    : !isRelativeCommand(entry.cmd) && commandExists(entry.cmd))) return entry;
  const bin = recon.entrypoints?.bins?.find((file) =>
    /\.[cm]?js$/i.test(file) && fs.statSync(path.resolve(rootDir, file), { throwIfNoEntry: false })?.isFile());
  return bin ? { ...resolveCommandAndArgs(rootDir, process.execPath, [bin]), label: bin } : null;
}

function readInput(file, option) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    throw new Error(option + ' 无法读取 JSON，请检查文件路径和格式。');
  }
}

const validSeverities = new Set(['P0', 'P1', 'P2', 'P3', 'P0-Blocker', 'P1-Critical', 'P2-Major', 'P3-Minor']);

function findingsFrom(input, option) {
  const findings = Array.isArray(input) ? input : input?.findings;
  if (!Array.isArray(findings) || findings.some((finding) =>
    !finding || typeof finding.ruleId !== 'string' ||
    !validSeverities.has(finding.severity) ||
    (finding.os != null && !Array.isArray(finding.os)))) {
    throw new Error(option + ' 需要有效的发现列表。');
  }
  return findings.map((f) => ({ ...f, severity: normalizeSeverity(f.severity) }));
}

function printResult(data, options, isReport) {
  const { format, out } = options;
  if (isReport && (out || format === 'both')) {
    const files = writeReports(data, out);
    if (format === 'both') console.log(JSON.stringify(files, null, 2));
  }
  if (format === 'json' || (format === 'both' && !isReport)) console.log(JSON.stringify(data, null, 2));
  if (format === 'md') console.log(renderMarkdownReport(data).trimEnd());
  if (format === 'summary') {
    const { counts, verdict, score, coverage } = data;
    console.log(verdict + ' · ' + score + '/100 · ' +
      ['P0', 'P1', 'P2', 'P3'].map((severity) => severity + '=' + counts[severity]).join(' ') +
      ` · 覆盖=${coverage.level} [实测:${coverage.nativeTestedOs.join(',') || '无'} | 仅语法:${coverage.syntaxOnlyOs.join(',') || '无'} | 未实测:${coverage.staticOrSimulatedOs.join(',') || '无'}]`);
  }
}

const controller = new AbortController();
for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
  process.on(signal, () => {
    process.exitCode = code;
    controller.abort();
  });
}

async function main(args) {
  const options = parseArgs(args);
  if (options.version) {
    let version = '0.5.0';
    for (const rel of ['../../../package.json', '../package.json']) {
      const candidate = fileURLToPath(new URL(rel, import.meta.url));
      if (fs.statSync(candidate, { throwIfNoEntry: false })?.isFile()) {
        version = readInput(candidate, 'package.json').version || version;
        break;
      }
    }
    console.log(version);
    return;
  }
  if (options.help || !options.command) {
    console.log(help);
    return;
  }
  const { command, directory, mode, timeoutMs, failOn } = options;
  const rootDir = path.resolve(directory);
  const stat = fs.statSync(rootDir, { throwIfNoEntry: false });
  if (!stat) throw new Error('目标目录不存在，请检查路径。');
  if (!stat.isDirectory()) throw new Error('目标是文件，请指定项目目录。');

  const input = options.input ? readInput(options.input, '--input') : null;
  const extra = options.extra ? findingsFrom(readInput(options.extra, '--extra'), '--extra') : [];
  const inputFindings = options.input && (Array.isArray(input) || input?.findings !== undefined)
    ? findingsFrom(input, '--input') : [];
  if (options.input && !Array.isArray(input) && (!input || typeof input !== 'object')) {
    throw new Error('--input 需要检查数据对象或发现列表。');
  }
  const reportInput = command === 'report' && !Array.isArray(input) ? input : null;
  const targetOs = !options.hasExplicitOs && Array.isArray(reportInput?.targetOs) && reportInput.targetOs.length
    ? reportInput.targetOs : options.targetOs;
  const testedInCi = reportInput?.testedInCi ??
    Object.entries(reportInput?.osMatrix ?? {}).filter(([, row]) => row?.testedInCi).map(([target]) => target);

  const extraSkipped = [];
  if (options.noExec && ['fuzz', 'fuzz-http', 'config-torture', 'lifecycle'].includes(command)) {
    const output = { target: options.cmd ? path.basename(options.cmd) : rootDir, hostOs, mode, casesRun: 0, passed: 0,
      skipped: true, reason: noExecReason, findings: [], forensics: [] };
    if (command === 'config-torture') Object.assign(output, { configIntegrity: [], uncovered: [] });
    else if (command === 'fuzz-http') Object.assign(output, {
      target: options.url ?? readProjectConfig(rootDir).data?.httpUrl ?? rootDir, checks: [], blocker: false,
    });
    else output.rounds = [];
    extraSkipped.push({ entry: command, reason: noExecReason });
    const report = options.format === 'md' || options.format === 'summary';
    printResult(report ? buildReportData({ recon: {}, mode, targetOs, extraSkipped,
      [{ fuzz: 'fuzz', 'fuzz-http': 'fuzzHttp', 'config-torture': 'configTorture', lifecycle: 'lifecycle' }[command]]: [output],
    }) : output, options, false);
    return;
  }

  const configOnly = command === 'fuzz-http' || (['fuzz', 'lifecycle'].includes(command) && options.cmd);
  const skipMutation = command === 'mutate' && options.noExec;
  const walk = configOnly || skipMutation || (command === 'report' && input?.recon) ? null : walkRepo(rootDir);
  const recon = skipMutation ? {} : configOnly ? { projectConfig: readProjectConfig(rootDir) } :
    command === 'report' && input?.recon ? input.recon : runRecon(rootDir, walk);
  const verifyCmd = options['verify-cmd'];
  const preflight = command === 'all' || command === 'preflight' ? runPreflight(rootDir, recon, { verifyCmd }) :
    command === 'report' ? input?.preflight ?? null : null;
  const projectConfig = recon.projectConfig?.data;
  const allowEnv = [...new Set([...(projectConfig?.allowEnv ?? []), ...options.allowEnv])];
  const expectWriteKeys = [...new Set([projectConfig?.expectWriteKeys ?? [], options.expectWriteKeys].flat())];
  const fuzzOptions = { mode, timeoutMs, signal: controller.signal, repeat: options.repeat, allowEnv,
    forensicsDir: options['forensics-dir'] || options.out || null, fuzzFiles: options.fuzzFiles,
    crashTest: options.crashTest, crashRecovery: options.crashRecovery };
  const hostileEnv = options.hostileEnv || projectConfig?.hostileEnv;
  const sandboxOptions = { mode, timeoutMs, useContainer: options.container, keepSandbox: options.keepSandbox,
    verifyCmd, noExec: options.noExec, preflight, allowEnv,
    hostilePath: hostileEnv || options.hostilePath || projectConfig?.hostilePath,
    readonlySource: hostileEnv || options.readonlySource || projectConfig?.readonlySource,
    localeTz: hostileEnv || options.localeTz || projectConfig?.localeTz,
    caseSensitive: options.caseSensitive || projectConfig?.caseSensitive };
  const findings = [...inputFindings, ...extra];
  let claims = command === 'report' ? input?.claims ?? [] : [];
  let fuzz = command === 'report' ? input?.fuzz ?? [] : [];
  const httpFuzz = command === 'report' ? input?.fuzzHttp ?? [] : [];
  const configTorture = command === 'report' ? input?.configTorture ?? [] : [];
  const lifecycle = command === 'report' ? input?.lifecycle ?? [] : [];
  let mutation = reportInput?.mutation ?? null;
  let sandbox = command === 'report' ? input?.sandbox ?? null : null;
  let output = command === 'preflight' ? preflight : recon;

  if (command === 'claims' || command === 'all' || (command === 'report' && !options.input)) {
    claims = extractClaims(rootDir, recon, walk);
    output = claims;
  }
  if (command === 'scan' || command === 'all' || (command === 'report' && !options.input)) {
    const scanOptions = { targetOs, ignoreCfg: loadBadtestIgnore(rootDir) };
    findings.push(...scanOsRules(rootDir, walk, recon, scanOptions),
      ...scanReleaseRules(rootDir, walk, recon, scanOptions));
    output = deduplicateFindings(findings);
  }
  if (command === 'sandbox' || (command === 'all' && mode !== 'quick')) {
    sandbox = await runSandbox(rootDir, recon, sandboxOptions);
    output = sandbox;
  }
  const configFiles = options['config-file']?.split(',').map((file) => file.trim()) ?? projectConfig?.configFiles;
  const httpUrl = options.url ?? projectConfig?.httpUrl;
  const jsBins = () => (recon.entrypoints?.bins ?? []).filter((file) =>
    /\.[cm]?js$/i.test(file) && fs.statSync(path.resolve(rootDir, file), { throwIfNoEntry: false })?.isFile());
  if (command === 'all' && options.noExec) {
    if (jsBins().length) extraSkipped.push({ entry: 'fuzz', reason: noExecReason });
    if (httpUrl) extraSkipped.push({ entry: 'fuzz-http', reason: noExecReason });
    if (configFiles?.length) extraSkipped.push({ entry: 'config-torture', reason: noExecReason });
    if (projectConfig?.lifecycleCmd) extraSkipped.push({ entry: 'lifecycle', reason: noExecReason });
    if (options.mutate) extraSkipped.push({ entry: 'mutate', reason: noExecReason });
  }
  if (command === 'fuzz') {
    if (options.cmd) {
      const entry = resolveEntrypoint(rootDir, options);
      fuzz = [await fuzzCli(entry.cmd, entry.args, fuzzOptions)];
      output = fuzz[0];
    } else {
      const bins = jsBins();
      if (!bins.length) throw new Error('未检测到可执行的 JS bin 入口，请通过 --cmd <命令> 指定。');
      for (const file of bins) {
        if (controller.signal.aborted) return;
        const entry = resolveCommandAndArgs(rootDir, process.execPath, [file]);
        fuzz.push(await fuzzCli(entry.cmd, entry.args, {
          ...fuzzOptions, label: file, expectedVersion: recon.version ?? null,
        }));
      }
      output = fuzz.length === 1 ? fuzz[0] : fuzz;
    }
  } else if (command === 'all' && mode !== 'quick' && !options.noExec && (!options.container || options.allowHostFuzz)) {
    for (const file of jsBins()) {
      if (controller.signal.aborted) return;
      const entry = resolveCommandAndArgs(rootDir, process.execPath, [file]);
      fuzz.push(await fuzzCli(entry.cmd, entry.args, {
        ...fuzzOptions, label: file, expectedVersion: recon.version ?? null,
      }));
    }
  }

  const configuredTimeout = projectConfig?.timeoutMs;
  const projectTimeout = Number.isInteger(configuredTimeout) && configuredTimeout >= 1 &&
    configuredTimeout <= 2147483647 ? configuredTimeout : undefined;
  if (command === 'fuzz-http' || (command === 'all' && mode !== 'quick' && !options.noExec && httpUrl)) {
    if (!httpUrl) throw new Error('请通过 --url 或 httpUrl 指定本机回环 URL。');
    if (!controller.signal.aborted) {
      const routes = options.routes?.split(',').map(route => route.trim()) ?? projectConfig?.httpRoutes;
      output = await fuzzHttp(httpUrl, { mode, routes, timeoutMs: timeoutMs ?? projectTimeout });
      httpFuzz.push(output);
    }
  }
  if (command === 'config-torture' ||
      (command === 'all' && mode !== 'quick' && !options.noExec && configFiles?.length)) {
    const entry = configEntrypoint(rootDir, recon, options);
    if (!entry && command === 'config-torture') {
      throw new Error('未检测到启动入口，请设置 startCmd 或通过 --cmd <命令> 指定。');
    }
    if (!entry) extraSkipped.push({ entry: 'config-torture', reason: '已声明 configFiles 但缺少 startCmd / --cmd 或可执行 bin' });
    if (entry && !controller.signal.aborted) {
      output = await tortureConfig(entry.cmd, entry.args, {
        ...fuzzOptions, timeoutMs: timeoutMs ?? projectTimeout, configFiles, label: entry.label, sourceRoot: rootDir,
        expectWrite: Boolean(options['expect-write'] || projectConfig?.expectWrite), expectWriteKeys,
        allowGracefulReject: Boolean(options['allow-graceful-reject'] || projectConfig?.allowGracefulReject),
      });
      configTorture.push(output);
    }
  }

  if (command === 'lifecycle' ||
      (command === 'all' && mode !== 'quick' && !options.noExec && projectConfig?.lifecycleCmd)) {
    const standalone = command === 'lifecycle';
    const configuredCommand = projectConfig?.lifecycleCmd ?? (standalone ? projectConfig?.startCmd : undefined);
    const entry = resolveEntrypoint(rootDir, standalone ? options : {}, configuredCommand);
    if (!entry && standalone) {
      throw new Error('未检测到生命周期入口，请设置 lifecycleCmd、startCmd 或通过 --cmd <命令> 指定。');
    }
    if (entry && !controller.signal.aborted) {
      output = await runLifecycle(entry.cmd, entry.args, { ...fuzzOptions, timeoutMs: timeoutMs ?? projectTimeout });
      lifecycle.push(output);
    }
  }

  if (controller.signal.aborted) return;
  if (command === 'mutate' || (command === 'all' && options.mutate && mode !== 'quick' && !options.noExec)) {
    mutation = await runMutationCheck(rootDir, recon, {
      verifyCmd, timeoutMs: timeoutMs ?? projectTimeout, allowEnv, noExec: options.noExec, maxMutants: options.maxMutants,
    });
    output = mutation;
  }
  const data = buildReportData({ recon, claims, findings, fuzz, fuzzHttp: httpFuzz, configTorture, lifecycle, mutation, sandbox, preflight,
    mode, targetOs, testedInCi, extraSkipped });
  const isReport = command === 'all' || command === 'report';
  const reportFormat = options.format === 'md' || options.format === 'summary';
  printResult(isReport || reportFormat ? data : output, options, isReport);
  if (failOn !== 'none' && (data.counts.P0 || (failOn === 'p1' && data.counts.P1))) process.exitCode = 2;
}

try {
  await main(process.argv.slice(2));
} catch (error) {
  if (!controller.signal.aborted) {
    const message = String(error.message ?? error).replace(/[\r\n]+/g, ' ');
    console.error('badtest：' + message);
    process.exitCode = 1;
  }
}
