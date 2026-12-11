import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import { createServer } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { runCaseSensitiveCheck } from '../skills/badtest/scripts/lib/case-sensitive.mjs';
import { extractClaims } from '../skills/badtest/scripts/lib/claims.mjs';
import { tortureConfig } from '../skills/badtest/scripts/lib/config-torture.mjs';
import { createEvilFiles } from '../skills/badtest/scripts/lib/evil-corpus.mjs';
import { captureHangForensics } from '../skills/badtest/scripts/lib/forensics.mjs';
import { isRuleSuppressed, walkRepo } from '../skills/badtest/scripts/lib/fs-walk.mjs';
import { fuzzCli, runCase } from '../skills/badtest/scripts/lib/fuzz-cli.mjs';
import { assertLoopbackUrl, fuzzHttp } from '../skills/badtest/scripts/lib/fuzz-http.mjs';
import { runLifecycle } from '../skills/badtest/scripts/lib/lifecycle.mjs';
import { findMutants, runMutationCheck } from '../skills/badtest/scripts/lib/mutate.mjs';
import { runPreflight } from '../skills/badtest/scripts/lib/preflight.mjs';
import { runRecon } from '../skills/badtest/scripts/lib/recon.mjs';
import { buildReportData, computeVerdict, deduplicateFindings, generateCiMatrixYaml, renderMarkdownReport, writeReports } from '../skills/badtest/scripts/lib/report.mjs';
import { scanOsRules } from '../skills/badtest/scripts/lib/rules-os.mjs';
import { scanReleaseRules } from '../skills/badtest/scripts/lib/rules-release.mjs';
import { runSandbox } from '../skills/badtest/scripts/lib/sandbox.mjs';
import { buildIsolatedEnv, commandExists, detectPlatformGuard, maskSecret, parseInlineIgnores, readJsonSafe } from '../skills/badtest/scripts/lib/utils.mjs';

const repo = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(repo, 'skills', 'badtest', 'scripts', 'badtest.mjs');
const cleanPackage = fileURLToPath(new URL('fixtures/clean-pkg/', import.meta.url));
const isWindows = process.platform === 'win32';
const allPlatforms = ['linux', 'macos', 'windows'];

function write(root, file, content) {
  const absolute = path.join(root, file);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  return absolute;
}

function temporaryTest(name, run, options = {}) {
  test(name, options, async context => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-test-'));
    try {
      await run(root, context);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
}

function finding(findings, ruleId, file) {
  const match = findings.find(item => item.ruleId === ruleId && (file === undefined || item.file === file));
  assert.ok(match, [ruleId, file].filter(Boolean).join(' in ') + ' missing. Found ' +
    findings.map(item => item.ruleId + ' in ' + item.file).join(', '));
  return match;
}

function osScan(root, options) {
  return scanOsRules(root, walkRepo(root), {}, options);
}

function run(command, args) {
  const result = spawnSync(command, args, { cwd: repo, encoding: 'utf8', timeout: 60000 });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function cliJson(status, ...args) {
  const result = run(process.execPath, [cli, ...args]);
  assert.equal(result.status, status, result.stderr || result.stdout);
  return JSON.parse(result.stdout);
}

temporaryTest('utils parse JSONC, interpret ignore directives, mask strings and detect commands and guards', root => {
  const valid = write(root, 'config.jsonc', '{ // a line comment\n "url": "https://example.test", /* block */ "list": [1,], }');
  assert.deepEqual(readJsonSafe(valid), { ok: true, data: { url: 'https://example.test', list: [1] },
    error: null, truncated: false });
  const malformed = readJsonSafe(write(root, 'invalid.json', '{"key": }'));
  assert.equal(malformed.ok, false);
  assert.equal(malformed.data, null);
  assert.ok(malformed.error);
  assert.deepEqual(parseInlineIgnores('// badtest-ignore: FIRST, SECOND'), new Set(['FIRST', 'SECOND']));
  assert.deepEqual(parseInlineIgnores('', '// badtest-ignore-next-line: *'), new Set(['*']));
  assert.deepEqual(parseInlineIgnores('// badtest-ignore-next-line: FIRST'), new Set());
  assert.equal(maskSecret('small'), '***');
  assert.equal(maskSecret('abcdefghij'), 'abcd***ij');
  assert.equal(commandExists('node'), true);
  assert.equal(commandExists('badtest-test-no-such-executable'), false);
  for (const [guard, target, file] of [
    ["if (process.platform === 'darwin') {", 'macos', 'source.js'],
    ["if sys.platform == 'win32':", 'windows', 'source.py'],
    ['#[cfg(windows)]', 'windows', 'source.rs'],
    ['if runtime.GOOS == "linux" {', 'linux', 'source.go'],
    ['if [ "$(uname)" = Darwin ]; then', 'macos', 'source.sh'],
  ]) {
    const result = detectPlatformGuard([guard, '  work()'], 1, file);
    assert.equal(result.guarded, true, guard);
    assert.deepEqual(result.targets, new Set([target]), guard);
  }
  assert.equal(detectPlatformGuard(['work()'], 0, 'source.txt').guarded, false);
  for (const [file, lines] of [
    ['source.js', ['if (process.platform === "darwin") {', '  work();', '}', 'function other() {', '  work();']],
    ['source.py', ['if sys.platform == "darwin":', '  work()', 'work()']],
    ['source.sh', ['if [ "$(uname)" = Darwin ]; then', '  work', 'fi', 'work']],
    ['source.sh', ['case "$(uname)" in', '  Darwin) work ;;', 'esac', 'work']],
    ['source.c', ['#if defined(__APPLE__)', '  work();', '#endif', 'work();']],
  ]) assert.equal(detectPlatformGuard(lines, lines.length - 1, file).guarded, false, file);
});

temporaryTest('hang forensics snapshots a live child and saves a sanitized artifact', async root => {
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  await once(child, 'spawn');
  try {
    const token = 'sk' + '-' + 'x'.repeat(30);
    const capture = captureHangForensics(child.pid, {
      forensicsDir: root, label: 'sleeping child', lastStderr: token, actionLog: ['timeout'],
    });
    assert.equal(capture.pid, child.pid);
    assert.match(capture.processTree, new RegExp('\\b' + child.pid + '\\b'));
    assert.match(path.basename(capture.artifactPath), /^forensics-sleeping-child-\d+\.txt$/);
    const artifact = fs.readFileSync(capture.artifactPath, 'utf8');
    assert.ok(artifact.includes('timeout') && artifact.includes(maskSecret(token)));
    assert.ok(!artifact.includes(token));
    assert.match(capture.probes.processTree.command, /^(?:ps|tasklist) /);
    assert.match(capture.probes.stack.command, /^sample /);
    assert.equal(capture.probes.stack.exitCode, null);
    assert.match(capture.probes.stack.reason, /captureSample 未启用|当前平台不支持/);
    assert.ok(artifact.includes(JSON.stringify(capture.probes, null, 2)));
  } finally {
    const closed = once(child, 'close');
    child.kill('SIGKILL');
    await closed;
  }
});

temporaryTest('config torture detects uncaught JSON failures and accepts recovery', async root => {
  const readConfig = 'JSON.parse(fs.readFileSync("nested/config.json", "utf8"));';
  const script = write(root, 'read-config.mjs', 'import fs from "node:fs";\n' + readConfig);
  const resilient = write(root, 'recover-config.mjs',
    'import fs from "node:fs";\ntry { ' + readConfig + ' } catch { console.log("Using defaults"); }');
  const opts = { configFiles: ['nested/config.json'] };
  const broken = await tortureConfig(process.execPath, [script], opts);
  assert.equal(finding(broken.findings, 'FOOL_CONFIG_CRASH').severity, 'P1-Critical');
  assert.ok(broken.passed < broken.casesRun);
  const recovered = await tortureConfig(process.execPath, [resilient], opts);
  assert.equal(recovered.casesRun, isWindows ? 6 : 7);
  assert.equal(recovered.passed, recovered.casesRun);
  assert.deepEqual(recovered.findings, []);
  await assert.rejects(tortureConfig(process.execPath, [resilient], { configFiles: ['../outside.json'] }), /相对文件路径/);
});

temporaryTest('config torture strictly checks nonzero exits and permits explicit graceful rejection', async root => {
  const script = write(root, 'reject.mjs', 'console.error("Configuration rejected"); process.exitCode = 1;');
  const strict = await tortureConfig(process.execPath, [script]);
  assert.equal(strict.passed, 0);
  assert.equal(finding(strict.findings, 'FOOL_CONFIG_RECOVERY_FAILED').severity, 'P1-Critical');
  const concurrentFailures = strict.findings.filter(({ ruleId }) => ruleId === 'FOOL_CONCURRENT_SAVE_FAIL');
  assert.equal(concurrentFailures.length, 3);
  assert.ok(concurrentFailures.every(({ severity, status }) => severity === 'P1-Critical' && status === 'VERIFIED_FAIL'));
  const relaxed = await tortureConfig(process.execPath, [script], { allowGracefulReject: true });
  assert.equal(relaxed.passed, relaxed.casesRun - 1);
  assert.ok(relaxed.findings.every(({ ruleId }) => ruleId === 'FOOL_CONCURRENT_SAVE_FAIL'));
});

temporaryTest('config torture detects corrupt saves and lost writes and accepts all three markers', async root => {
  const prefix = [
    'import fs from "node:fs";',
    'const { BADTEST_CONFIG_FILE: file, BADTEST_INSTANCE_ID: id } = process.env;',
    'if (!file) process.exit(0);',
  ].join('\n') + '\n';
  const corrupt = write(root, 'corrupt.mjs', prefix + 'fs.writeFileSync(file, "{");');
  const lost = write(root, 'lost.mjs', prefix + 'fs.writeFileSync(file, JSON.stringify({ writes: { [id]: true } }));');
  const clean = write(root, 'clean.mjs', prefix + [
    'const lock = file + ".lock";',
    'while (true) {',
    '  try { fs.mkdirSync(lock); break; }',
    '  catch (error) { if (error.code !== "EEXIST") throw error; }',
    '  await new Promise(resolve => setTimeout(resolve, 10));',
    '}',
    'try {',
    '  const config = JSON.parse(fs.readFileSync(file, "utf8"));',
    '  config.writes[id] = true;',
    '  fs.writeFileSync(file, JSON.stringify(config));',
    '} finally { fs.rmdirSync(lock); }',
  ].join('\n'));
  const corrupted = await tortureConfig(process.execPath, [corrupt]);
  assert.equal(finding(corrupted.findings, 'FOOL_CONFIG_CORRUPTED_ON_SAVE').severity, 'P0-Blocker');
  assert.deepEqual(corrupted.configIntegrity, [{
    file: 'config.json', exists: true, validJson: false, modified: true, size: 1,
    verificationLevel: 'integrity-only', missingInstances: [],
  }]);
  const lostUpdate = await tortureConfig(process.execPath, [lost]);
  assert.equal(finding(lostUpdate.findings, 'FOOL_CONFIG_LOST_UPDATE').severity, 'P1-Critical');
  const unchanged = await tortureConfig(process.execPath, ['-e', ''], { expectWrite: true });
  assert.equal(unchanged.configIntegrity[0].modified, false);
  finding(unchanged.findings, 'FOOL_CONFIG_LOST_UPDATE');
  const saved = await tortureConfig(process.execPath, [clean], { expectWrite: true });
  assert.equal(saved.passed, saved.casesRun);
  assert.deepEqual(saved.findings, []);
  assert.equal(saved.configIntegrity[0].validJson, true);
  assert.equal(saved.configIntegrity[0].modified, true);
});

temporaryTest('CLI fuzz creates real file fixtures and follows up to four help subcommands', async root => {
  const files = new Map(createEvilFiles(root).map(item => [item.name, item.path]));
  assert.equal(fs.statSync(files.get('empty.bin')).size, 0);
  assert.equal(fs.readFileSync(files.get('deep-nested.json'), 'utf8'), '['.repeat(500) + '0' + ']'.repeat(500));
  assert.deepEqual(fs.readFileSync(files.get('invalid-utf8.txt')), Buffer.from([0xff, 0xfe, 0x80, 0xc0, 0xaf, 0x0a]));
  assert.equal(fs.readFileSync(files.get('bom-crlf.json'), 'utf8'), '\uFEFF{"ok":true}\r\n');
  assert.equal(JSON.parse(fs.readFileSync(files.get('proto-pollution.json'), 'utf8')).__proto__.polluted, true);
  if (isWindows) assert.equal(files.has('escape-link'), false);
  else assert.equal(fs.readlinkSync(files.get('escape-link')), path.join(os.tmpdir(), 'badtest-nonexistent-escape-target'));

  const script = write(root, 'fixture-cli.mjs', [
    'import fs from "node:fs";',
    'const [first, second] = process.argv.slice(2);',
    'if (first === "--help") console.log("  options  Heading\\n  alpha  First\\n  alpha  Duplicate\\n  beta  Second\\n  gamma  Third\\n  delta  Fourth\\n  extra  Fifth");',
    'if (second === "--help") console.log("usage");',
    'if (first?.includes("evil-files") && fs.lstatSync(first)) console.error("    at read (fixture.mjs:1:1)");',
  ].join('\n'));
  const result = cliJson(0, 'fuzz', root, '--cmd', process.execPath, '--args', script, '--mode', 'quick', '--fuzz-files');
  assert.equal(result.findings.filter(item => item.ruleId === 'CLI_RAW_STACKTRACE' && item.evidence.startsWith('file:')).length,
    files.size);
  const subcommands = await fuzzCli(process.execPath, [script], { mode: 'quick', fuzzSubcommands: true });
  assert.equal(subcommands.casesRun, 15);
  assert.deepEqual(subcommands.findings.filter(item => item.ruleId === 'FOOL_EXIT_ZERO_ON_ERROR' &&
    item.evidence.startsWith('subcmd:')).map(item => item.evidence.split(':')[1]), ['alpha', 'beta', 'gamma', 'delta']);
});

temporaryTest('config crash test checks JSON and attempts restart with the same stale lock', root => {
  const script = write(root, 'config-crash.mjs', [
    'import fs from "node:fs";',
    'if (process.env.BADTEST_CRASH_PROBE) {',
    '  fs.writeFileSync(process.env.BADTEST_CONFIG_FILE, "{");',
    '  fs.writeFileSync("config.lock", "locked");',
    '  setInterval(() => {}, 1000);',
    '} else if (fs.existsSync("config.lock")) process.exitCode = 4;',
  ].join('\n'));
  const result = cliJson(0, 'config-torture', root, '--cmd', process.execPath, '--args', script,
    '--mode', 'quick', '--crash-test');
  assert.equal(result.casesRun - result.passed, 1);
  assert.match(finding(result.findings, 'FOOL_CONFIG_CORRUPTED_ON_CRASH').evidence, /sigkill-mid-write/);
  assert.match(finding(result.findings, 'FOOL_STALE_LOCK_RECOVERY_FAIL').evidence, /code=4.*config\.lock/);
});

temporaryTest('lifecycle finds stale locks, growing disk use and a failed crash restart', root => {
  const script = write(root, 'lifecycle-crash.mjs', [
    'import fs from "node:fs";',
    'fs.mkdirSync("nested", { recursive: true });',
    'if (process.env.BADTEST_CRASH_PROBE) {',
    '  fs.writeFileSync("nested/crash.pid", "123");',
    '  setInterval(() => {}, 1000);',
    '} else if (fs.existsSync("nested/crash.pid")) process.exitCode = 5;',
    'else {',
    '  fs.writeFileSync("nested/leftover.lock", "locked");',
    '  fs.appendFileSync("nested/log", Buffer.alloc(400 * 1024));',
    '}',
  ].join('\n'));
  const result = cliJson(0, 'lifecycle', root, '--cmd', process.execPath, '--args', script, '--repeat', '4', '--crash-recovery');
  finding(result.findings, 'LIFECYCLE_STALE_LOCK');
  finding(result.findings, 'LIFECYCLE_DISK_LEAK');
  finding(result.findings, 'LIFECYCLE_CRASH_RECOVERY_FAIL');
  assert.equal(result.rounds.length, 4);
  assert.equal(result.rounds.at(-1).diskBytes - result.rounds[0].diskBytes, 1200 * 1024);
  assert.deepEqual(result.crashRecovery, {
    executed: true, killedMidRun: true, staleLocksBeforeRestart: ['crash.pid', 'leftover.lock'].map(file => path.join('nested', file)),
    recovered: false, code: 5, timedOut: false,
  });
});

temporaryTest('HTTP checks stay on loopback and honor no-exec', async root => {
  for (const url of ['https://example.org', 'http://127.0.0.1.example.org', 'file://localhost/']) {
    assert.throws(() => assertLoopbackUrl(url), /仅允许测试本机回环地址/);
  }
  assert.equal(assertLoopbackUrl('http://[::1]:8080').hostname, '[::1]');
  await assert.rejects(fuzzHttp('http://127.0.0.1', { routes: ['//example.org'] }), /同一本机服务/);
  const url = 'http://127.0.0.1:1';
  write(root, '.badtest.json', { httpUrl: url, httpRoutes: ['/api'] });
  assert.equal(runRecon(root).projectConfig.valid, true);
  const skipped = cliJson(0, 'fuzz-http', root, '--no-exec');
  assert.deepEqual([skipped.target, skipped.skipped, skipped.casesRun, skipped.checks], [url, true, 0, []]);
});

temporaryTest('HTTP integration detects bad-input errors and loss of a loopback service', async (root, context) => {
  let requests = 0;
  let healthRequests = 0;
  const postSizes = [];
  const server = createServer(async (req, res) => {
    requests++;
    res.setHeader('Connection', 'close');
    if (req.url !== '/api') {
      res.writeHead(404).end();
    } else if (req.method === 'POST') {
      let size = 0;
      for await (const chunk of req) size += chunk.length;
      postSizes.push(size);
      res.writeHead(500).end('Error\n    at handler (server.mjs:1:1)');
    } else {
      if (++healthRequests === 6) server.close();
      res.writeHead(200).end('OK');
    }
  });
  server.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
  } catch (error) {
    if (!['EACCES', 'EPERM'].includes(error.code)) throw error;
    context.skip('Loopback socket binding is restricted: ' + error.code);
    return;
  }
  try {
    const url = 'http://127.0.0.1:' + server.address().port;
    write(root, '.badtest.json', { httpUrl: url, httpRoutes: ['/api'] });
    const skipped = cliJson(0, 'fuzz-http', root, '--no-exec');
    assert.deepEqual([skipped.target, skipped.skipped, skipped.casesRun, requests], [url, true, 0, 0]);
    const result = await fuzzHttp(url, { routes: ['/api'] });
    finding(result.findings, 'HTTP_5XX_ON_BAD_INPUT');
    finding(result.findings, 'HTTP_RAW_STACKTRACE');
    finding(result.findings, 'HTTP_SERVER_CRASHED');
    assert.equal(postSizes.at(-1), 256 * 1024);
    assert.equal(result.checks.find(check => check.name === 'concurrent-burst').passed, true);
    const report = buildReportData({ recon: {}, fuzzHttp: [result] });
    assert.ok(report.coverage.executedEntrypoints.includes('fuzz-http:' + url));
    assert.equal(report.osMatrix[result.hostOs].status, 'VERIFIED_FAIL');
    const blocked = await fuzzHttp(url);
    assert.equal(blocked.blocker, true);
    finding(blocked.findings, 'HTTP_SERVER_UNREACHABLE');
  } finally {
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
});

temporaryTest('lifecycle records intermittent failures and timeout forensics in round order', async root => {
  const flaky = write(root, 'flaky.mjs', [
    'console.log(process.env.BADTEST_ROUND + "/" + process.env.BADTEST_TOTAL_ROUNDS);',
    'if (process.env.BADTEST_ROUND === "2") process.exitCode = 1;',
  ].join('\n'));
  const result = await runLifecycle(process.execPath, [flaky], { repeat: 4, forensicsDir: root, label: 'flaky app' });
  assert.equal(result.casesRun, 4);
  assert.equal(result.passed, 3);
  assert.equal(result.failed, 1);
  assert.equal(finding(result.findings, 'CLI_FLAKY_FAILURE').severity, 'P1-Critical');
  assert.deepEqual(result.rounds.map(({ round, code, stdoutTail }) => [round, code, stdoutTail.trim()]),
    [[1, 0, '1/4'], [2, 1, '2/4'], [3, 0, '3/4'], [4, 0, '4/4']]);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(root, 'lifecycle-rounds-flaky-app.json'), 'utf8')), result.rounds);
  const hanging = await runLifecycle(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    repeat: 1, timeoutMs: 150, forensicsDir: root, label: 'hanging app',
  });
  assert.equal(hanging.rounds[0].timedOut, true);
  const hangFinding = finding(hanging.findings, 'LIFECYCLE_HANG');
  assert.equal(hangFinding.forensics.artifactPath, hanging.rounds[0].forensicsPath);
  assert.ok(fs.existsSync(hanging.rounds[0].forensicsPath));
  const failed = await runLifecycle(process.execPath, ['-e', 'process.exitCode = 1'], { repeat: 2 });
  assert.equal(failed.failed, 2);
  finding(failed.findings, 'LIFECYCLE_FAILED');
  assert.ok(!failed.findings.some(({ ruleId }) => ruleId === 'CLI_FLAKY_FAILURE'));
});

temporaryTest('CLI fuzz detects intermittent startup failures over four rounds', async root => {
  const script = write(root, 'flaky.mjs', [
    'import fs from "node:fs";',
    'if (process.argv[2] === undefined || process.argv[2] === "--help") {',
    '  if (fs.existsSync("state")) { fs.unlinkSync("state"); process.exitCode = 1; }',
    '  else { fs.writeFileSync("state", "1"); console.log("Usage"); }',
    '} else { console.error("Unknown option"); process.exitCode = 1; }',
  ].join('\n'));
  const result = await fuzzCli(process.execPath, [script], { mode: 'quick', repeat: 4 });
  assert.match(finding(result.findings, 'CLI_FLAKY_FAILURE').evidence, /2\/4/);
  assert.deepEqual(result.rounds.map(({ round, caseName, code }) => [round, caseName, code]),
    [[1, 'repeat', 0], [2, 'repeat', 1], [3, 'repeat', 0], [4, 'repeat', 1]]);
  const help = await fuzzCli(process.execPath, [script], { mode: 'quick', repeat: 2, repeatArgs: ['--help'] });
  assert.deepEqual(help.rounds.map(({ caseName, code }) => [caseName, code]), [['help', 0], ['help', 1]]);
  const broken = write(root, 'broken.mjs', 'console.error("Invalid input"); process.exitCode = 1;');
  const failed = await fuzzCli(process.execPath, [broken], { mode: 'quick', repeat: 2 });
  const reports = failed.findings.filter(({ ruleId }) => /^CLI_(?:REPEAT|FLAKY)_FAIL/.test(ruleId));
  assert.deepEqual(reports.map(({ ruleId, severity, category, status, evidence }) =>
    [ruleId, severity, category, status, evidence]),
  [['CLI_REPEAT_FAILED', 'P1-Critical', 'BUG', 'VERIFIED_FAIL', '0/2 轮通过']]);
});

temporaryTest('dynamic checks report unexpected signals and publish their source OS', async root => {
  const script = write(root, 'signal.mjs', 'process.kill(process.pid, "SIGTERM");');
  const opts = { mode: 'quick' };
  const results = await Promise.all([
    fuzzCli(process.execPath, [script], opts),
    tortureConfig(process.execPath, [script], opts),
    runLifecycle(process.execPath, [script], { ...opts, repeat: 2 }),
  ]);
  const hostOs = { darwin: 'macos', linux: 'linux' }[process.platform];
  for (const result of results) {
    assert.equal(result.hostOs, hostOs);
    assert.ok(result.casesRun > 0);
    assert.equal(result.passed, 0);
    const signalFindings = result.findings.filter(({ ruleId }) => ruleId === 'CLI_UNEXPECTED_SIGNAL');
    assert.equal(signalFindings.length, result.casesRun);
    for (const item of signalFindings) {
      assert.deepEqual([item.severity, item.category, item.status, item.os],
        ['P1-Critical', 'FOOLPROOF', 'VERIFIED_FAIL', [hostOs]]);
      assert.match(item.evidence, /意外信号 SIGTERM$/);
    }
  }
}, { skip: isWindows });

temporaryTest('timed-out cases kill descendants on Windows and POSIX', async root => {
  const descendant = write(root, 'descendant.cjs', [
    'const fs = require("node:fs");',
    'fs.writeFileSync("started", "");',
    'setTimeout(() => fs.writeFileSync("survived", ""), 3500);',
  ].join('\n'));
  const parent = write(root, 'parent.cjs', [
    'const { spawn } = require("node:child_process");',
    'spawn(process.execPath, [process.argv[2]], { stdio: "ignore" });',
    'setInterval(() => {}, 100);',
  ].join('\n'));
  const outcome = await runCase(process.execPath, [parent, descendant], {
    cwd: root, timeoutMs: 2000, captureSample: false,
  });
  assert.equal(outcome.timedOut, true);
  assert.equal(fs.existsSync(path.join(root, 'started')), true);
  await new Promise(resolve => setTimeout(resolve, 3700));
  assert.equal(fs.existsSync(path.join(root, 'survived')), false);
});

temporaryTest('CLI validates repeat bounds and runs config torture through both entrypoints', root => {
  for (const repeat of ['0', '51', '2.5']) {
    const result = run(process.execPath, [cli, 'fuzz', root, '--repeat', repeat]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /--repeat.*1.*50/);
  }
  for (const repeat of ['1', '50']) {
    assert.equal(run(process.execPath, [cli, 'fuzz', root, '--repeat', repeat, '--help']).status, 0);
  }
  write(root, 'read-config.mjs',
    'import fs from "node:fs";\ntry { JSON.parse(fs.readFileSync("settings.json", "utf8")); } catch {}');
  write(root, '.badtest.json', {
    startCmd: [process.execPath, 'read-config.mjs'],
    lifecycleCmd: [process.execPath, 'read-config.mjs'],
    configFiles: ['settings.json'],
  });
  const direct = cliJson(0, 'config-torture', root, '--mode', 'quick', '--config-file', 'settings.json');
  assert.equal(direct.casesRun, isWindows ? 5 : 6);
  assert.equal(direct.passed, direct.casesRun);
  const report = cliJson(0, 'all', root, '--mode', 'standard', '--format', 'json');
  assert.equal(report.configTorture.length, 1);
  assert.ok(report.coverage.executedEntrypoints.includes('config-torture:' + report.configTorture[0].target));
  assert.equal(report.lifecycle[0].passed, 5);
  assert.ok(report.coverage.executedEntrypoints.includes('lifecycle:' + report.lifecycle[0].target));
  const markdown = renderMarkdownReport(report);
  assert.match(markdown, /配置测试/);
  assert.match(markdown, /生命周期测试[\s\S]*第 5 轮/);
  const lifecycle = cliJson(0, 'lifecycle', root, '--cmd', process.execPath, '--args', 'read-config.mjs', '--repeat', '2');
  assert.equal(lifecycle.passed, 2);
});

temporaryTest('file walker skips dependencies and applies path and rule ignores', root => {
  write(root, '.gitignore', 'git-ignored.txt\n');
  write(root, '.badtestignore', 'ignored/\nrule:WIN_HARDCODED_TMP:src/*.js\n');
  for (const file of ['node_modules/lib/index.js', 'git-ignored.txt', 'ignored/file.txt', 'src/app.js']) {
    write(root, file, '');
  }
  const walk = walkRepo(root);
  assert.deepEqual(walk.files.map(file => file.relPosix).sort(), ['.badtestignore', '.gitignore', 'src/app.js']);
  assert.equal(isRuleSuppressed(walk.ignoreCfg, 'WIN_HARDCODED_TMP', 'src/app.js'), true);
  assert.equal(isRuleSuppressed(walk.ignoreCfg, 'WIN_PATH_DELIMITER', 'src/app.js'), false);
  assert.equal(isRuleSuppressed(walk.ignoreCfg, 'WIN_HARDCODED_TMP', 'app.js'), false);
});

temporaryTest('file walker marks a broken symlink', root => {
  fs.symlinkSync('missing.txt', path.join(root, 'broken.txt'));
  const [entry] = walkRepo(root).files;
  assert.equal(entry.relPosix, 'broken.txt');
  assert.equal(entry.isSymlink, true);
  assert.equal(entry.isBrokenSymlink, true);
}, { skip: isWindows });

temporaryTest('file walker preserves tracked files inside ignored directories', root => {
  write(root, '.gitignore', 'ignored/\n');
  write(root, 'ignored/nested/tracked.txt', 'tracked');
  write(root, 'ignored/nested/untracked.txt', 'untracked');
  for (const args of [['init', '-q'], ['add', '-f', 'ignored/nested/tracked.txt']]) {
    const output = run('git', ['-C', root, ...args]);
    assert.equal(output.status, 0, output.stderr);
  }
  assert.deepEqual(walkRepo(root).files.map(file => file.relPosix), ['.gitignore', 'ignored/nested/tracked.txt']);
}, { skip: !commandExists('git') });

temporaryTest('recon identifies project archetypes and three CI operating systems', root => {
  write(root, 'package.json', {
    name: 'combined', version: '1.0.0', bin: './cli.mjs', main: './index.mjs',
    dependencies: { express: '*', react: '*', '@modelcontextprotocol/sdk': '*' },
  });
  write(root, 'plugin.json', { name: 'combined' });
  write(root, 'tools/run.sh', '#!/bin/sh\n');
  write(root, '.github/workflows/test.yml',
    'jobs:\n  test:\n    strategy:\n      matrix:\n        os: [ubuntu-latest, macos-latest, windows-latest]\n');
  const { archetypes, ci } = runRecon(root);
  assert.deepEqual(archetypes.sort(), [
    'agent-plugin', 'cli', 'library-sdk', 'mcp-server', 'shell-script', 'web-api', 'web-ui',
  ]);
  assert.deepEqual(ci.testedOs.sort(), allPlatforms);
  assert.deepEqual(ci.configuredOs.sort(), allPlatforms);
  assert.equal(ci.has3OsMatrix, true);
});

temporaryTest('recon detects runner settings and ignores comments and command text', root => {
  write(root, '.github/workflows/test.yml', [
    '# runs-on: macos-latest',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest # windows-latest',
    '    steps:',
    '      - run: echo windows-latest',
    '      - run: |',
    '          runs-on: macos-latest',
  ].join('\n'));
  assert.deepEqual(runRecon(root).ci.configuredOs, ['linux']);
});

temporaryTest('claims requires strict package and Claude manifest JSON', root => {
  write(root, 'package.json', '{"name": }');
  write(root, '.claude-plugin/plugin.json', '{/* comment */ "name": "claude"}');
  write(root, 'plugin.json', '{/* comment */ "name": "native",}');
  const check = () => extractClaims(root, {}, walkRepo(root)).findings;
  let findings = check();
  for (const file of ['package.json', '.claude-plugin/plugin.json']) {
    const item = finding(findings, 'MANIFEST_INVALID_JSON', file);
    assert.deepEqual([item.severity, item.category, item.status], ['P0-Blocker', 'PACKAGING', 'STATIC_DEFECT']);
  }
  write(root, 'package.json', '{/* comment */ "name": "package"}');
  findings = check();
  assert.deepEqual(findings.filter(item => item.ruleId === 'MANIFEST_INVALID_JSON').map(item => item.file).sort(),
    ['.claude-plugin/plugin.json', 'package.json']);
  write(root, 'plugin.json', '{"name": }');
  finding(check(), 'MANIFEST_INVALID_JSON', 'plugin.json');
});

temporaryTest('claims checks links, entries, stubs and plugin metadata', root => {
  write(root, 'README.md', '[Missing documentation](./missing.md)\n');
  write(root, 'package.json', { main: './missing.mjs' });
  write(root, 'index.mjs', 'throw new Error("Not ' + 'implemented");\n');
  write(root, 'plugin.json', { name: 'native', skills: './skills/', suggestedPrompts: ['a', 'b', 'c', 'd'] });
  write(root, '.claude-plugin/plugin.json', { name: 'claude', skills: './skills/' });
  write(root, 'hooks/hooks.json', {});
  write(root, 'skills/demo/SKILL.md', '---\nname: demo\n---\n');
  write(root, 'gif/plugin.json', { name: 'gif-logo', logo: './logo.gif' });
  write(root, 'gif/logo.gif', 'fixture');
  write(root, 'url/plugin.json', { name: 'url-logo', logo: 'https://example.test/logo.png' });
  write(root, 'missing/plugin.json', { name: 'missing-logo', logo: './logo.png' });

  const { findings } = extractClaims(root, {}, walkRepo(root));
  for (const [id, file] of [
    ['CLAIM_BROKEN_LINK', 'README.md'],
    ['CLAIM_MISSING_ENTRY', 'package.json'],
    ['CLAIM_UNIMPLEMENTED_STUB', 'index.mjs'],
    ['PLUGIN_TOO_MANY_PROMPTS', 'plugin.json'],
    ['PLUGIN_MISPLACED_HOOKS', 'plugin.json'],
    ['SKILL_BAD_FRONTMATTER', 'skills/demo/SKILL.md'],
    ['PLUGIN_BAD_LOGO', 'gif/plugin.json'],
    ['PLUGIN_BAD_LOGO', 'url/plugin.json'],
    ['PLUGIN_BAD_LOGO', 'missing/plugin.json'],
  ]) finding(findings, id, file);
  assert.deepEqual(findings.filter(item => item.ruleId === 'PLUGIN_UNKNOWN_FIELD')
    .map(item => [item.file, item.evidence]), [['plugin.json', 'skills']]);
});

temporaryTest('Windows rules cover Unix assumptions, shebangs and PowerShell encoding', root => {
  write(root, 'app.mjs', [
    'const scratch = "' + '/tmp/data";',
    'spawn' + '("grep", []);',
    'spawn' + '("npm", ["test"]);',
    'const entries = PATH.' + 'split(":");',
  ].join('\n'));
  write(root, 'package.json', { scripts: { env: 'DEBUG=1 node app.mjs', unix: 'cp input output' } });
  write(root, 'worker.py', 'open("notes.txt")\nos.fork()\n');
  write(root, 'run.sh', '#!/bin/sh\r\n');
  write(root, 'unicode.ps1', 'Write-Output "café"\n');
  write(root, 'output.ps1', 'Set-' + 'Content log.txt "plain"\n');
  const findings = osScan(root, { targetOs: ['windows'] });
  for (const [id, file] of [
    ['WIN_HARDCODED_TMP', 'app.mjs'],
    ['WIN_UNIX_CMD_SPAWN', 'app.mjs'],
    ['WIN_NODE_SPAWN_CMD', 'app.mjs'],
    ['WIN_PATH_DELIMITER', 'app.mjs'],
    ['WIN_NPM_SCRIPT_ENV_PREFIX', 'package.json'],
    ['WIN_NPM_SCRIPT_UNIX_CMD', 'package.json'],
    ['WIN_PY_OPEN_ENCODING', 'worker.py'],
    ['WIN_CRLF_SHEBANG', 'run.sh'],
    ['WIN_PS_ENCODING', 'unicode.ps1'],
    ['WIN_PS_ENCODING', 'output.ps1'],
  ]) finding(findings, id, file);
  assert.equal(finding(findings, 'WIN_POSIX_FORK', 'worker.py').status, 'CAPABILITY_BLOCKER');
});

temporaryTest('Windows filename checks accept synthetic entries without creating them', root => {
  const files = ['CON.txt', 'Foo.js', 'foo.js'].map(relPosix => ({ relPosix, isSymlink: true }));
  const findings = scanOsRules(root, { files, dirs: [] }, {}, { targetOs: ['windows'] });
  finding(findings, 'WIN_RESERVED_NAME', 'CON.txt');
  assert.equal(finding(findings, 'WIN_CASE_COLLISION', 'foo.js').evidence, 'Foo.js / foo.js');
});

temporaryTest('macOS rules detect GNU options, newer Bash syntax and Linux paths', root => {
  const lines = [
    ['MAC_GNU_SED', 'sed' + ' -r s/a/b/ input'],
    ['MAC_GNU_DATE', 'date' + ' -d tomorrow'],
    ['MAC_GNU_GREP', 'grep' + ' -P pattern input'],
    ['MAC_GNU_STAT_FIND', 'stat' + ' -c %s input'],
    ['MAC_GNU_STAT_FIND', 'xargs' + ' -r echo'],
    ['MAC_BASH32_SYNTAX', 'declare' + ' -A values'],
    ['MAC_BASH32_SYNTAX', 'echo hello ' + '|& cat'],
    ['MAC_LINUX_PROC_SYS', 'cat "' + '/proc/version"'],
    ['MAC_HOMEBREW_PREFIX', 'tool="' + '/opt/homebrew/bin/tool"'],
  ];
  write(root, 'commands.sh', ['#!/usr/bin/env bash', ...lines.map(([, source]) => source)].join('\n'));
  const findings = osScan(root, { targetOs: ['macos'] });
  for (const [id, evidence] of lines) {
    assert.ok(findings.some(item => item.ruleId === id && item.evidence === evidence), evidence);
  }
  assert.equal(finding(findings, 'MAC_LINUX_PROC_SYS').status, 'CAPABILITY_BLOCKER');
});

temporaryTest('Linux rules detect import case mismatches, Bash syntax and platform dependencies', root => {
  write(root, 'widget.mjs', 'export const widget = 1;\n');
  write(root, 'app.mjs', 'import ' + "'./Widget.mjs';\n");
  write(root, 'direct.sh', '#!/bin/sh\n[[ -f input ]]\n');
  write(root, 'env.sh', '#!/usr/bin/env sh\nsource settings\n');
  write(root, 'mac.sh', 'pb' + 'copy\n');
  write(root, 'windows.py', 'import ' + 'winreg\n');
  write(root, 'gui.sh', 'xdg-' + 'open document\n');

  const findings = osScan(root, { targetOs: ['linux'] });
  assert.equal(finding(findings, 'LINUX_IMPORT_CASE', 'app.mjs').severity, 'P0-Blocker');
  finding(findings, 'LINUX_DASH_BASHISM', 'direct.sh');
  finding(findings, 'LINUX_DASH_BASHISM', 'env.sh');
  finding(findings, 'LINUX_GUI_HEADLESS', 'gui.sh');
  assert.equal(finding(findings, 'LINUX_MAC_ONLY_CMD', 'mac.sh').status, 'CAPABILITY_BLOCKER');
  assert.equal(finding(findings, 'LINUX_WIN_ONLY_API', 'windows.py').status, 'CAPABILITY_BLOCKER');
});

temporaryTest('Linux flags a shell script missing its executable bit', root => {
  fs.chmodSync(write(root, 'run.sh', '#!/bin/sh\n'), 0o644);
  finding(osScan(root, { targetOs: ['linux'] }), 'LINUX_EXEC_BIT_MISSING', 'run.sh');
}, { skip: isWindows });

temporaryTest('platform guards, rule suppressions, test severity and target filters', root => {
  write(root, 'unguarded.mjs', 'run("pb' + 'copy");\n');
  write(root, 'guarded.mjs', 'if (process.platform === "darwin") {\n  run("pb' + 'copy");\n}\n');
  const scratch = 'const scratch = "' + '/tmp/data";';
  write(root, 'inline.js', scratch + ' PATH.' + 'split(":"); // badtest-ignore: WIN_HARDCODED_TMP\n');
  write(root, 'prod.js', scratch);
  write(root, 'tests/foo.js', scratch);
  write(root, 'brew.sh', 'tool="' + '/opt/homebrew/bin/tool"\n');

  const findings = osScan(root);
  assert.deepEqual(findings.filter(item => item.ruleId === 'LINUX_MAC_ONLY_CMD')
    .map(item => item.file), ['unguarded.mjs']);
  assert.equal(findings.some(item => item.ruleId === 'WIN_HARDCODED_TMP' && item.file === 'inline.js'), false);
  finding(findings, 'WIN_PATH_DELIMITER', 'inline.js');
  assert.equal(finding(findings, 'WIN_HARDCODED_TMP', 'prod.js').severity, 'P1-Critical');
  assert.equal(finding(findings, 'WIN_HARDCODED_TMP', 'tests/foo.js').severity, 'P3-Minor');
  const macOnly = osScan(root, { targetOs: ['macos'] });
  finding(macOnly, 'MAC_HOMEBREW_PREFIX', 'brew.sh');
  assert.ok(macOnly.every(item => item.os.length === 1 && item.os[0] === 'macos'));
});

temporaryTest('Linux scan finds CRLF shebangs and macOS commands outside closed guards', root => {
  write(root, 'run.sh', '#!/bin/sh\r\nexit 0\r\n');
  write(root, 'scoped.mjs', 'if (process.platform === "darwin") {\n  run("pb' + 'copy");\n}\nrun("pb' + 'copy");\n');
  const findings = cliJson(0, 'scan', root, '--os', 'linux');
  assert.deepEqual(finding(findings, 'WIN_CRLF_SHEBANG', 'run.sh').os, ['linux']);
  assert.deepEqual(findings.filter(item => item.ruleId === 'LINUX_MAC_ONLY_CMD').map(item => item.line), [4]);
});

temporaryTest('platform reachability honors negation, nested guards and file hints', root => {
  const check = (lines, file, expected) => {
    const { guarded, reachableOs } = detectPlatformGuard(lines, lines.length - 1, file);
    assert.equal(guarded, true);
    assert.deepEqual(reachableOs, new Set(expected));
  };
  check(["if (process.platform !== 'win32') {", "  if (process.platform === 'linux') {", '    work();'],
    'app.mjs', ['linux']);
  check(['#[cfg(not(windows))]', 'fn work() {}'], 'app.rs', ['linux', 'macos']);
  check(['#ifndef _WIN32', '  work();'], 'app.c', ['linux', 'macos']);
  check(["if sys.platform not in ('win32',):", '  work()'], 'app.py', ['linux', 'macos']);
  check(['work()'], 'app_windows.go', ['windows']);
  check(['work()'], 'app_darwin.go', ['macos']);
  check(['work()'], 'app_linux.go', ['linux']);
  check(['work()'], 'app.win32.js', ['windows']);
  check(['work()'], 'app.ps1', ['windows']);

  const condition = 'if (process.platform ';
  write(root, 'guards.mjs', [
    condition + '=== "win32") { read("/tmp/x"); }',
    condition + '!== "win32") { read("/tmp/x"); }',
    condition + '=== "win32") { spawn("npm.cmd"); }',
    condition + '=== "win32") { spawn("npm"); }',
    'spawn("npm.cmd");',
  ].join('\n'));
  write(root, 'script.ps1', 'Set-Content file "中文"');
  const findings = osScan(root);
  assert.deepEqual(findings.filter(item => item.ruleId === 'WIN_HARDCODED_TMP').map(item => item.line), [1]);
  assert.deepEqual(findings.filter(item => item.ruleId === 'WIN_NODE_SPAWN_CMD').map(item => item.line), [4, 5]);
  assert.equal(finding(findings, 'WIN_PS_ENCODING', 'script.ps1').category, 'OS_WIN');
});

temporaryTest('release rules detect packaging and source defects and redact the fake credential', root => {
  const fake = 'AK' + 'IA' + '1234567890ABCDEF';
  write(root, 'notes.txt', fake + '\n');
  write(root, '.env', 'APP_MODE=development\n');
  write(root, '.env.example', 'APP_MODE=development\n');
  write(root, 'package.json', { name: 'release', version: '1.0.0', devDependencies: { checker: '*' } });
  write(root, 'plugin.json', { name: 'release', version: '2.0.0' });
  write(root, 'app.mjs', [
    'import checker from "checker";',
    'const config = "' + '/Users/example/project/config";',
    'ev' + 'al(value);',
    'ex' + 'ec("echo " + input);',
    'const tls = { rejectUnauthorized' + ': false };',
    'const cors = { origin: "*", credentials' + ': true };',
    'try { run(); } catch ' + '{}',
    'fet' + 'ch(url);',
    'if (error) process.ex' + 'it(0);',
  ].join('\n'));
  write(root, 'parse.py', 'pickle.' + 'loads(value)\nyaml.' + 'load(value)\n');
  write(root, 'cleanup.sh', 'r' + 'm -rf "$output"\n');

  const walk = walkRepo(root);
  const findings = scanReleaseRules(root, walk, runRecon(root, walk));
  const leak = finding(findings, 'REL_SECRET_LEAK', 'notes.txt');
  assert.equal(leak.evidence, maskSecret(fake));
  assert.equal(leak.evidence.includes(fake), false);
  assert.deepEqual(findings.filter(item => item.ruleId === 'REL_ENV_TRACKED')
    .map(item => item.file), ['.env']);
  for (const [id, file] of [
    ['REL_HARDCODED_DEV_PATH', 'app.mjs'],
    ['REL_VERSION_DRIFT', 'plugin.json'],
    ['REL_DEVDEP_IN_PROD', 'app.mjs'],
    ['REL_MISSING_LICENSE', 'LICENSE'],
    ['REL_PKG_NO_FILES', 'package.json'],
    ['SEC_EVAL_EXEC', 'app.mjs'],
    ['SEC_SHELL_INJECTION', 'app.mjs'],
    ['SEC_TLS_DISABLED', 'app.mjs'],
    ['SEC_CORS_WILDCARD_CREDS', 'app.mjs'],
    ['FOOL_EMPTY_CATCH', 'app.mjs'],
    ['FOOL_MISSING_TIMEOUT', 'app.mjs'],
    ['FOOL_EXIT_ZERO_ON_ERROR', 'app.mjs'],
    ['FOOL_UNSAFE_RM', 'cleanup.sh'],
  ]) finding(findings, id, file);
  assert.deepEqual(findings.filter(item => item.ruleId === 'SEC_EVAL_EXEC' && item.file === 'parse.py')
    .map(item => item.line), [1, 2]);
});

temporaryTest('CLI fuzzing verifies version drift, invalid-argument handling, stack traces and hangs', async root => {
  const label = 'sample-cli.mjs';
  const script = write(root, label, [
    'import fs from "node:fs";',
    'const arg = process.argv[2];',
    'if (arg === "--help") console.log("Sample CLI help");',
    'else if (arg === "--version") console.log("9.9.9");',
    'else if (arg === "--badtest-nonexistent-flag-xyz") console.log("Unknown option");',
    'else if (arg === "--") console.error("Error: fixture\\n    at main (sample-cli.mjs:1:1)");',
    'else if (arg === undefined) {',
    '  const input = fs.readFileSync(0, "utf8");',
    '  if (input === "" || input.includes("hang")) setTimeout(() => {}, 10000);',
    '}',
  ].join('\n'));
  const { findings } = await fuzzCli(process.execPath, [script], {
    label, expectedVersion: '1.0.0', timeoutMs: 300,
  });
  for (const [id, evidence] of [
    ['REL_VERSION_DRIFT', /version.*1\.0\.0.*9\.9\.9/],
    ['FOOL_EXIT_ZERO_ON_ERROR', /unknown-flag.*0/],
    ['UX_ERROR_TO_STDOUT', /unknown-flag.*stderr/],
    ['CLI_RAW_STACKTRACE', /^separator \| .+/],
    ['CLI_HANG_TIMEOUT', /^stdin-empty \| .*300ms/],
  ]) {
    const match = finding(findings, id, label);
    assert.equal(match.status, 'VERIFIED_FAIL');
    assert.match(match.evidence, evidence);
    assert.equal(match.evidence.includes('***'), false);
  }
});

temporaryTest('recon discovers Python and other project test entrypoints', root => {
  write(root, 'main.py', 'print("fixture")\n');
  write(root, 'pytest.ini', '[pytest]\n');
  write(root, 'tests/test_main.py', 'def test_main():\n    assert True\n');
  write(root, 'desktop.spec', 'a = Analysis(["main.py"])\n');
  write(root, 'requirements.txt', 'fastapi\n');
  write(root, 'Cargo.toml', '[package]\n');
  write(root, 'go.mod', 'module example.test/fixture\n');
  write(root, 'package.json', { scripts: { test: 'node --test' } });
  const config = { testCmd: ['pytest', '-q'], configFiles: ['settings.toml'], entrypoints: ['main.py'], timeoutMs: 4000 };
  write(root, '.badtest.json', config);
  const recon = runRecon(root);
  assert.deepEqual(recon.projectConfig, { exists: true, valid: true, error: null, data: config, validationErrors: [] });
  assert.deepEqual(recon.entrypoints.pythonMains, ['main.py']);
  assert.deepEqual(recon.entrypoints.pythonTests, ['pytest.ini', 'tests/test_main.py']);
  assert.deepEqual(recon.entrypoints.pyinstallerSpecs, ['desktop.spec']);
  assert.deepEqual(recon.entrypoints.configFiles, ['settings.toml']);
  assert.ok(recon.archetypes.includes('web-api'));
  assert.ok(recon.archetypes.includes('desktop-app'));
  assert.deepEqual(recon.entrypoints.testCommands.map(({ cmd, args }) => [cmd, ...args]), [
    ['pytest', '-q'], ['pytest'], ['npm', 'test'], ['cargo', 'test'], ['go', 'test', './...'],
  ]);
  const yaml = generateCiMatrixYaml(recon);
  assert.match(yaml, /pip install -r requirements\.txt/);
  assert.match(yaml, /pytest -q/);
  assert.doesNotMatch(yaml, /unittest discover/);
});

temporaryTest('preflight rejects invalid JSON and reports unavailable tools as capability blockers', root => {
  write(root, '.badtest.json', '{"testCmd": ["pytest"], }');
  const recon = runRecon(root);
  assert.equal(recon.projectConfig.valid, false);
  const invalid = cliJson(2, 'preflight', root, '--fail-on', 'p1');
  assert.equal(invalid.ok, false);
  assert.equal(finding(invalid.findings, 'CONFIG_INVALID_JSON', '.badtest.json').status, 'STATIC_DEFECT');
  const missing = runPreflight(root, {
    entrypoints: { pythonTests: ['pytest.ini'], pyinstallerSpecs: ['desktop.spec'] },
    tooling: {},
  }, { verifyCmd: ['badtest-fixture-missing-tool'] });
  assert.equal(missing.ok, false);
  for (const rule of ['PREFLIGHT_MISSING_RUNTIME', 'PREFLIGHT_MISSING_PYTEST', 'PREFLIGHT_MISSING_PYINSTALLER', 'PREFLIGHT_MISSING_TOOL']) {
    assert.equal(finding(missing.findings, rule).status, 'CAPABILITY_BLOCKER');
  }
  assert.equal(buildReportData({ recon, preflight: missing }).counts.P0, 0);
  assert.equal(computeVerdict([], recon, { preflight: missing }).counts.P2, 3);
});

temporaryTest('release rules report undeclared production dependencies and honor declarations and aliases', root => {
  write(root, 'package.json', {
    name: 'fixture', dependencies: { 'declared-pkg': '*' }, optionalDependencies: { optional: '*' },
    peerDependencies: { peer: '*' }, devDependencies: { dev: '*' },
  });
  write(root, 'tsconfig.json', '{ // path aliases\n "compilerOptions": { "paths": { "lib/*": ["./src/*"] } } }');
  write(root, 'app.ts', [
    "import 'ghost-pkg';", "import 'node:fs';", "import 'fs/promises';", "import 'fixture/subpath';",
    "import '#internal';", "import '@/utils';", "import 'lib/utils';", "import 'declared-pkg/subpath';",
    "import 'optional';", "import 'peer';", "import 'dev';",
  ].join('\n'));
  write(root, 'tests/app.test.mjs', "import 'test-only';\n");
  write(root, 'requirements-prod.txt', 'pyyaml>=6\nmy-library[extra]>=1\n');
  write(root, 'pyproject.toml', '[project]\ndependencies = [\n  "cachetools[extra]>=1", # "comment_only"\n]\n');
  write(root, 'local.py', '');
  write(root, 'src/local_package/__init__.py', '');
  write(root, 'app.py', [
    'import os, ghost_pkg', 'from another_ghost.submodule import name', 'import local, local_package',
    'import yaml, my_library, cachetools', 'from .relative import name',
    'try:', '    import optional_runtime', 'except ImportError:', '    optional_runtime = None',
    'if TYPE_CHECKING:', '    import optional_typing',
  ].join('\n'));
  write(root, 'tests/test_app.py', 'import test_only\n');
  const findings = scanReleaseRules(root, walkRepo(root), {});
  const undeclared = findings.filter(item => item.ruleId === 'PKG_UNDECLARED_DEPENDENCY');
  assert.equal(undeclared.length, 3, JSON.stringify(undeclared));
  for (const [file, evidence, confidence] of [
    ['app.ts', 'ghost-pkg', 'HIGH'], ['app.py', 'ghost_pkg', 'MEDIUM'], ['app.py', 'another_ghost', 'MEDIUM'],
  ]) {
    const item = undeclared.find(item => item.file === file && item.evidence === evidence);
    assert.ok(item, evidence);
    assert.equal(item.severity, 'P1-Critical');
    assert.equal(item.category, 'PACKAGING');
    assert.equal(item.confidence, confidence);
  }
  assert.equal(finding(findings, 'REL_DEVDEP_IN_PROD', 'app.ts').evidence, 'dev');
});

temporaryTest('readonly-source rejects writes to the source tree', root => {
  write(root, 'verify.cjs', "require('node:fs').writeFileSync(require('node:path').join(process.cwd(), 'source.txt'), 'sample');\n");
  const result = cliJson(2, 'sandbox', root, '--format', 'json', '--fail-on', 'p1',
    '--verify-cmd', '"' + process.execPath + '" verify.cjs', '--readonly-source');
  assert.deepEqual(result.hostileEnv.readonlySource, { supported: true, executed: true, passed: false });
  assert.match(finding(result.findings, 'SANDBOX_READONLY_WRITE_FAIL').evidence, /EACCES|EPERM/);
  assert.equal(result.tempDirCleaned, true);
}, { skip: isWindows || process.getuid?.() === 0 });

temporaryTest('readonly-source allows writes to the isolated temp directory', root => {
  write(root, 'verify.cjs', "require('node:fs').writeFileSync(require('node:path').join(require('node:os').tmpdir(), 'tmp.txt'), 'sample');\n");
  const result = cliJson(0, 'sandbox', root, '--format', 'json',
    '--verify-cmd', '"' + process.execPath + '" verify.cjs', '--readonly-source');
  assert.deepEqual(result.hostileEnv.readonlySource, isWindows ? {
    supported: false, executed: false, passed: false, reason: 'Windows 暂跳过只读源码树 chmod 校验',
  } : { supported: true, executed: true, passed: true });
  assert.equal(result.tempDirCleaned, true);
});

temporaryTest('locale-tz catches failures under both profiles', root => {
  write(root, 'verify.cjs', [
    "if (process.env.LANG === 'C' && process.env.TZ === 'UTC') throw Error('C locale');",
    "if (process.env.TZ === 'Pacific/Kiritimati') throw Error('UTC+14 timezone');",
  ].join('\n'));
  const result = cliJson(2, 'sandbox', root, '--format', 'json', '--fail-on', 'p1',
    '--verify-cmd', '"' + process.execPath + '" verify.cjs', '--locale-tz');
  assert.equal(result.checks.find(check => check.name === 'verifyCmd').passed, true);
  assert.deepEqual(result.hostileEnv.localeTz.map(({ profile, passed }) => [profile, passed]),
    [['C-UTC', false], ['UTC+14', false]]);
  assert.equal(result.findings.filter(item => item.ruleId === 'SANDBOX_LOCALE_TZ_FAIL').length, 2);
});

temporaryTest('hostile-path uses the expected directory for CLI flags and configuration', root => {
  write(root, 'verify.cjs', "require('node:assert/strict').equal(require('node:path').basename(process.cwd()), 'badtest 空格 (测试)');\n");
  write(root, '.badtest.json', { testCmd: [process.execPath, 'verify.cjs'] });
  for (const flag of ['--hostile-path', '--hostile-env']) {
    const result = cliJson(0, 'sandbox', root, '--format', 'json', flag);
    assert.equal(result.hostileEnv.hostilePath, true);
    assert.equal(result.checks.find(check => check.name === 'verifyCmd').passed, true);
    if (flag === '--hostile-env') assert.equal(result.hostileEnv.localeTz.length, 2);
  }
  write(root, '.badtest.json', { testCmd: [process.execPath, 'verify.cjs'], hostilePath: true });
  const result = cliJson(0, 'sandbox', root, '--format', 'json');
  assert.equal(result.hostileEnv.hostilePath, true);
  assert.equal(result.checks.find(check => check.name === 'verifyCmd').passed, true);
});

temporaryTest('case-sensitive check handles a sensitive host and platform capabilities', async root => {
  write(root, 'bin.mjs', 'export default 1;\n');
  const sensitiveHost = await runCaseSensitiveCheck(root, { host: { isCaseSensitiveFs: true } });
  assert.deepEqual(sensitiveHost, { supported: true, alreadyCaseSensitive: true, executed: false, passed: true,
    reason: '宿主机文件系统已区分大小写', checks: [], findings: [] });
  const recon = { host: { isCaseSensitiveFs: false }, entrypoints: { bins: ['bin.mjs'] } };
  const result = await runCaseSensitiveCheck(root, recon, { noExec: true });
  if (result.executed) {
    assert.equal(process.platform, 'darwin');
    assert.equal(result.supported, true);
    assert.equal(result.passed, true, JSON.stringify(result.findings));
    assert.deepEqual(result.checks, [{ name: 'case-sensitive:node --check', file: 'bin.mjs', passed: true }]);
  } else {
    assert.equal(result.supported, false);
    assert.deepEqual(result.findings, []);
    assert.match(result.reason, process.platform === 'darwin'
      ? /未找到 hdiutil|^hdiutil 挂载受限: / : /当前系统不支持 hdiutil/);
  }
});

temporaryTest('sandbox checks Python syntax in the copy', async root => {
  write(root, 'main.py', 'def broken(:\n');
  const result = await runSandbox(root, runRecon(root), { noExec: true });
  assert.equal(finding(result.findings, 'BUG_PYTHON_SYNTAX', 'main.py').status, 'VERIFIED_FAIL');
  assert.ok(result.executedEntrypoints.includes('py_compile'));
  assert.equal(fs.existsSync(path.join(root, '__pycache__')), false);
}, { skip: !commandExists('python3') && !commandExists('python') });

temporaryTest('sandbox checks spec references and runs quoted explicit commands in the copy', async root => {
  write(root, 'present.txt', 'fixture');
  write(root, 'desktop.spec', 'a = Analysis(["missing.py"], datas=[("present.txt", "destination"), ("missing-data", ".")])\n');
  write(root, 'verify script.cjs', [
    "const assert = require('node:assert/strict');",
    "const fs = require('node:fs');",
    "assert.deepEqual(process.argv.slice(2), ['two words', '']);",
    "assert.equal(fs.readFileSync('present.txt', 'utf8'), 'fixture');",
    "assert.equal(process.env.HOME, process.env.USERPROFILE);",
    "fs.writeFileSync('ran.txt', 'fixture');",
  ].join('\n'));
  const recon = runRecon(root);
  const verifyCmd = `"${process.execPath}" "verify script.cjs" "two words" ""`;
  const result = await runSandbox(root, recon, { verifyCmd });
  assert.deepEqual(result.findings.filter(item => item.ruleId === 'PKG_SPEC_MISSING_REF').map(item => item.evidence),
    ['missing.py', 'missing-data']);
  assert.equal(result.checks.find(check => check.name === 'verifyCmd').passed, true);
  assert.ok(result.executedEntrypoints.includes('verifyCmd'));
  assert.ok(result.skippedEntrypoints.some(({ entry }) => entry === 'desktop.spec'));
  assert.equal(fs.existsSync(path.join(root, 'ran.txt')), false);
  const skipped = await runSandbox(root, recon, { verifyCmd, noExec: true });
  assert.ok(skipped.skippedEntrypoints.some(({ entry }) => entry === 'verifyCmd'));
});

temporaryTest('sandbox detects bad bin and plugin structure and removes its copy', async root => {
  write(root, 'package.json', { name: 'sandbox-fixture', private: true, bin: './bin.mjs' });
  write(root, 'bin.mjs', 'export const = ;\n');
  write(root, 'plugin.json', { name: 'sandbox-fixture' });
  write(root, 'run.sh', '#!/bin/sh\nif true; then\n');
  const result = await runSandbox(root, runRecon(root));
  finding(result.findings, 'BUG_SYNTAX_ERROR', 'bin.mjs');
  finding(result.findings, 'PLUGIN_SANDBOX_BROKEN', 'plugin.json');
  if (!isWindows) finding(result.findings, 'BUG_SHELL_SYNTAX', 'run.sh');
  assert.equal(result.tempDirCleaned, true);
  assert.equal(fs.existsSync(result.tempDir), false);
});

temporaryTest('sandbox honors path exclusions and per-file rule suppressions', async root => {
  write(root, '.badtestignore', 'ignored/\nrule:BUG_SYNTAX_ERROR:muted.mjs\n');
  write(root, 'ignored/source.mjs', 'export const = ;\n');
  write(root, 'muted.mjs', 'export const = ;\n');
  write(root, 'visible.mjs', 'export const = ;\n');
  const recon = { entrypoints: { bins: ['muted.mjs', 'visible.mjs'] } };
  const result = await runSandbox(root, recon, { keepSandbox: true });
  try {
    assert.equal(fs.existsSync(path.join(result.tempDir, 'repo', 'ignored')), false);
    assert.equal(fs.existsSync(path.join(result.tempDir, 'repo', 'muted.mjs')), true);
    assert.deepEqual(result.findings.filter(({ ruleId }) => ruleId === 'BUG_SYNTAX_ERROR').map(({ file }) => file),
      ['visible.mjs']);
  } finally {
    fs.rmSync(result.tempDir, { recursive: true, force: true });
  }
});

temporaryTest('sandbox container version and syntax checks are marked nonbehavioral', async root => {
  const engine = write(root, 'engine', '#!/bin/sh\nexit 0\n');
  fs.chmodSync(engine, 0o755);
  write(root, 'bin.mjs', 'export const valid = true;');
  for (const bins of [[], ['bin.mjs']]) {
    const recon = { tooling: { containerEngine: engine }, entrypoints: { bins } };
    const sandbox = await runSandbox(root, recon, { useContainer: true });
    assert.deepEqual(sandbox.container.checks, [{ image: 'node:22-slim', passed: true, behavioral: false }]);
  }
}, { skip: isWindows });

temporaryTest('sandbox checks nested exports and type entries in the package tarball', async root => {
  write(root, 'package.json', {
    name: 'pack-fixture', version: '1.0.0', files: ['included.mjs'],
    exports: { '.': { import: ['./included.mjs', './omitted.mjs'] }, './*': './lib/*.mjs' },
    types: './index.d.ts', typings: './legacy.d.ts',
  });
  for (const file of ['included.mjs', 'omitted.mjs', 'index.d.ts', 'legacy.d.ts']) write(root, file, '');
  const result = await runSandbox(root, runRecon(root));
  const missing = result.findings.filter(item => item.ruleId === 'PKG_MISSING_IN_TARBALL');
  assert.equal(missing.length, 3);
  for (const file of ['./omitted.mjs', './index.d.ts', './legacy.d.ts']) {
    assert.ok(missing.some(item => item.severity === 'P0-Blocker' && item.evidence.endsWith(file)), file);
  }
  assert.equal(result.checks.find(check => check.name === 'npm pack')?.passed, false);

  write(root, 'package.json', { files: ['included.mjs'] });
  const failed = await runSandbox(root, runRecon(root));
  assert.equal(finding(failed.findings, 'PKG_PACK_FAILED', 'package.json').status, 'VERIFIED_FAIL');
  const failedVerdict = computeVerdict(failed.findings, {}, { sandbox: failed });
  assert.equal(failedVerdict.osMatrix[failed.hostOs].testedLocally, true);
  assert.equal(failedVerdict.osMatrix[failed.hostOs].status, 'VERIFIED_FAIL');
  assert.notEqual(failedVerdict.verdict, 'GO (CLEAN)');
}, { skip: !commandExists('npm') });

temporaryTest('CLI fuzz masks sensitive args and reports invalid version output', async root => {
  const script = write(root, 'version.mjs', 'console.log("version unavailable");\n');
  const { findings } = await fuzzCli(process.execPath, [script, '--token', 'fixture-value', '--api-key=second-value'], {
    mode: 'quick', expectedVersion: '1.0.0',
  });
  const broken = finding(findings, 'CLI_VERSION_BROKEN');
  assert.equal(broken.category, 'UX_ERROR');
  assert.match(broken.repro, /--token <REDACTED> --api-key=<REDACTED>/);
  assert.doesNotMatch(broken.repro, /fixture-value|second-value/);
});

test('Windows batch wrappers report a capability blocker before fuzzing', { skip: !isWindows }, async () => {
  const result = await fuzzCli('fixture.CMD');
  assert.equal(result.casesRun, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(finding(result.findings, 'CLI_WIN_BATCH_UNSUPPORTED').status, 'CAPABILITY_BLOCKER');
});

temporaryTest('reports merge findings, compute verdicts and write JSON and Markdown', root => {
  const base = { ruleId: 'SAMPLE', file: 'index.mjs', line: 1, evidence: 'example', confidence: 'HIGH' };
  const findings = deduplicateFindings([
    { ...base, severity: 'P2', os: ['linux'] },
    { ...base, severity: 'P0', confidence: 'LOW', os: ['windows'] },
    { ...base, severity: 'P2', os: ['macos'] },
    { ...base, ruleId: 'BLOCK', severity: 'P0' },
    { ...base, ruleId: 'OTHER', severity: 'P3' },
  ]);
  assert.deepEqual(findings.map(({ id, severity }) => [id, severity]), [
    ['BT-001', 'P0-Blocker'], ['BT-002', 'P0-Blocker'], ['BT-003', 'P2-Major'], ['BT-004', 'P3-Minor'],
  ]);
  assert.deepEqual([findings[0].confidence, findings[0].os], ['LOW', ['windows']]);
  assert.deepEqual([findings[2].confidence, findings[2].os], ['HIGH', ['linux', 'macos']]);
  const recon = { languages: ['JavaScript'], ci: { testedOs: allPlatforms } };
  const configured = computeVerdict([], recon);
  assert.equal(configured.verdict, 'GO (WITH WARNINGS)');
  for (const row of Object.values(configured.osMatrix)) {
    assert.equal(row.configuredInCi, true);
    assert.equal(row.testedInCi, false);
    assert.equal(row.status, 'UNVERIFIED_NEEDS_OS');
  }
  for (const [items, verdict] of [
    [findings, 'NO-GO (BLOCKED)'],
    [[{ ...base, severity: 'P1' }], 'CONDITIONAL GO (RISKY)'],
    [[{ ...base, severity: 'P2' }], 'GO (WITH WARNINGS)'],
    [[], 'GO (CLEAN)'],
  ]) assert.equal(computeVerdict(items, recon, { testedInCi: allPlatforms, fuzz: [{ target: 'cli', casesRun: 1 }] }).verdict, verdict);
  const yaml = generateCiMatrixYaml(recon);
  for (const runner of ['ubuntu-latest', 'macos-latest', 'windows-latest']) assert.ok(yaml.includes(runner));
  const data = buildReportData({ findings, recon });
  const outDir = path.join(root, 'reports');
  writeReports(data, outDir);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(outDir, 'badtest-report.json'), 'utf8')),
    JSON.parse(JSON.stringify(data)));
  const markdown = fs.readFileSync(path.join(outDir, 'badtest-report.md'), 'utf8');
  assert.match(markdown, /^# badtest /);
  assert.match(markdown, /NO-GO \(BLOCKED\)/);
  assert.match(markdown, /BT-001/);
});

test('report renders full, partial and static coverage and excludes blocked local checks', () => {
  const recon = {};
  const preflight = { ok: true, checks: [], findings: [] };
  const sandbox = { hostOs: 'linux', checks: [{ passed: true }], executedEntrypoints: ['verifyCmd'] };
  const full = buildReportData({ recon, sandbox, preflight, targetOs: ['linux'] });
  assert.equal(full.verdict, 'GO (CLEAN)');
  assert.equal(full.coverage.level, 'FULL');
  assert.deepEqual(full.coverage.nativeTestedOs, ['linux']);
  assert.match(renderMarkdownReport(full), /## 验证覆盖度\n\n- 覆盖级别 · FULL/);
  assert.match(renderMarkdownReport(full), /Preflight 预检 · 通过/);
  const partial = buildReportData({ recon, sandbox: { ...sandbox, skippedEntrypoints: [{ entry: 'app.py', reason: 'GUI' }] } });
  assert.equal(partial.coverage.level, 'PARTIAL');
  assert.deepEqual(partial.coverage.staticOrSimulatedOs, ['macos', 'windows']);
  assert.ok(partial.coverage.uncoveredEntrypoints.some(({ entry }) => entry === 'app.py'));
  const staticOnly = buildReportData({ recon });
  assert.equal(staticOnly.coverage.level, 'STATIC_ONLY');
  assert.match(renderMarkdownReport(staticOnly), /未运行动态入口/);
  const blocked = computeVerdict([], recon, { sandbox: { ...sandbox, checks: [{ passed: false, blocker: true }] } });
  assert.equal(blocked.osMatrix.linux.testedLocally, false);
  assert.equal(blocked.osMatrix.linux.status, 'CAPABILITY_BLOCKER');
});

test('report requires behavioral evidence and counts failed local pytest as native testing', () => {
  const syntax = buildReportData({
    recon: {}, targetOs: ['linux'],
    sandbox: { hostOs: 'linux', checks: [{ passed: true }], executedEntrypoints: ['py_compile app.py'] },
  });
  assert.equal(syntax.coverage.level, 'PARTIAL');
  assert.equal(syntax.verdict, 'GO (WITH WARNINGS)');
  assert.deepEqual(syntax.coverage.uncoveredEntrypoints, [
    { entry: 'linux:runtime-tests', reason: '仅执行语法或运行时探测，未运行功能或动态测试' },
  ]);
  assert.equal(syntax.osMatrix.linux.status, 'UNVERIFIED_NEEDS_OS');
  const failed = buildReportData({
    recon: {}, targetOs: ['linux'],
    sandbox: { hostOs: 'linux', checks: [{ passed: false }], executedEntrypoints: ['pytest'] },
  });
  assert.deepEqual(failed.coverage.nativeTestedOs, ['linux']);
  assert.deepEqual(failed.coverage.staticOrSimulatedOs, []);
  assert.equal(failed.osMatrix.linux.status, 'VERIFIED_FAIL');
});

test('report excludes zero-case runs and assigns behavioral evidence per platform', () => {
  const sandbox = {
    hostOs: 'macos', checks: [{ name: 'node --check', passed: true }],
    executedEntrypoints: ['node --check bin.mjs'],
    container: { checks: [{ passed: true, behavioral: false }, { passed: false, behavioral: true }] },
  };
  const opts = {
    recon: {}, targetOs: allPlatforms, sandbox,
    fuzz: [{ target: 'skipped-fuzz', casesRun: 0 }],
    configTorture: [{ target: 'skipped-config', casesRun: 0 }],
    lifecycle: [{ target: 'skipped-lifecycle', casesRun: 0 }, { target: 'app', hostOs: 'windows', casesRun: 1, passed: 0 }],
  };
  const report = buildReportData(opts);
  assert.deepEqual(report.coverage.executedEntrypoints, ['node --check bin.mjs', 'lifecycle:app']);
  assert.equal(report.coverage.level, 'PARTIAL');
  assert.equal(report.osMatrix.macos.testedLocally, false);
  assert.equal(report.osMatrix.macos.syntaxCheckedLocally, true);
  assert.deepEqual(report.coverage.nativeTestedOs, ['windows']);
  assert.deepEqual(report.coverage.syntaxOnlyOs, ['linux', 'macos']);
  assert.deepEqual(report.coverage.staticOrSimulatedOs, []);
  assert.match(renderMarkdownReport(report), /仅语法检查平台 · linux、macos/);
  assert.equal(report.osMatrix.macos.status, 'UNVERIFIED_NEEDS_OS');
  assert.equal(report.osMatrix.windows.testedLocally, true);
  assert.equal(report.osMatrix.windows.status, 'VERIFIED_FAIL');
  assert.equal(report.osMatrix.linux.testedInContainer, false);
  assert.equal(report.osMatrix.linux.status, 'UNVERIFIED_NEEDS_OS');
  const covered = buildReportData({
    ...opts, testedInCi: ['macos'],
    sandbox: { ...sandbox, container: { checks: [{ passed: true, behavioral: true }] } },
  });
  assert.equal(covered.osMatrix.macos.testedInCi, true);
  assert.equal(covered.osMatrix.macos.status, 'VERIFIED_PASS');
  assert.equal(covered.osMatrix.linux.testedInContainer, true);
  assert.equal(covered.osMatrix.linux.status, 'VERIFIED_PASS');
  assert.deepEqual(covered.coverage.syntaxOnlyOs, []);
  assert.equal(covered.coverage.level, 'FULL');
});

temporaryTest('report gate distinguishes risky P0 findings from verified or high confidence blockers', root => {
  const base = { ruleId: 'SAMPLE', file: 'bin.mjs', status: 'STATIC_DEFECT', severity: 'P0' };
  for (const [confidence, status, verdict, blocked] of [
    ['LOW', 'STATIC_DEFECT', 'CONDITIONAL GO (RISKY)', false],
    ['MEDIUM', 'STATIC_DEFECT', 'CONDITIONAL GO (RISKY)', false],
    ['HIGH', 'STATIC_DEFECT', 'NO-GO (BLOCKED)', true],
    ['LOW', 'VERIFIED_FAIL', 'NO-GO (BLOCKED)', true],
  ]) {
    const input = write(root, 'input.json', { recon: {}, findings: [{ ...base, confidence, status }] });
    const report = cliJson(2, 'report', root, '--input', input, '--format', 'json', '--fail-on', 'p0');
    assert.equal(report.counts.P0, 1);
    assert.equal(report.verdict, verdict);
    assert.equal(report.gateBlocked, blocked);
  }
});

temporaryTest('report input preserves target scope, source OS, dynamic data and CI evidence', root => {
  const preflight = { ok: true, checks: [], findings: [] };
  const fuzz = [{ target: 'cli', hostOs: 'windows', casesRun: 1, passed: 1 }];
  const configTorture = [{ target: 'config', hostOs: 'windows', casesRun: 1, passed: 1 }];
  const lifecycle = [{ target: 'app', hostOs: 'windows', casesRun: 1, passed: 1 }];
  const input = {
    recon: { host: { platform: 'linux' } }, targetOs: ['windows', 'macos'], preflight, fuzz, configTorture, lifecycle,
    osMatrix: { macos: { testedInCi: true } },
  };
  const file = write(root, 'report.json', input);
  const args = ['report', root, '--input', file, '--format', 'json'];
  const report = cliJson(0, ...args);
  assert.deepEqual(report.targetOs, input.targetOs);
  assert.deepEqual(Object.keys(report.osMatrix), input.targetOs);
  assert.deepEqual([report.preflight, report.fuzz, report.configTorture, report.lifecycle],
    [preflight, fuzz, configTorture, lifecycle]);
  assert.deepEqual(report.coverage.executedEntrypoints, ['fuzz:cli', 'config-torture:config', 'lifecycle:app']);
  assert.equal(report.osMatrix.windows.testedLocally, true);
  assert.equal(report.osMatrix.macos.testedLocally, false);
  assert.equal(report.osMatrix.macos.testedInCi, true);
  assert.equal(report.coverage.level, 'FULL');
  write(root, 'report.json', { ...input, testedInCi: ['linux'] });
  const override = cliJson(0, ...args, '--os', 'linux,macos');
  assert.deepEqual(override.targetOs, ['linux', 'macos']);
  assert.equal(override.osMatrix.linux.testedLocally, false);
  assert.equal(override.osMatrix.linux.testedInCi, true);
  assert.equal(override.osMatrix.macos.testedInCi, false);
});

test('finding dedup uses full evidence and reproduction strings', () => {
  const prefix = 'shared text '.repeat(10);
  const item = { ruleId: 'EXAMPLE', file: 'bin.mjs', line: 1, evidence: prefix + 'a', repro: prefix + 'a' };
  const findings = deduplicateFindings([
    { ...item, os: ['linux'] }, { ...item, os: ['macos'] },
    { ...item, evidence: prefix + 'b', os: ['linux'] },
    { ...item, repro: prefix + 'b', os: ['windows'] },
  ]);
  assert.deepEqual(findings.map(({ evidence, repro, os }) => [evidence, repro, os]), [
    [prefix + 'a', prefix + 'a', ['linux', 'macos']],
    [prefix + 'b', prefix + 'a', ['linux']],
    [prefix + 'a', prefix + 'b', ['windows']],
  ]);
});

temporaryTest('CLI rejects invalid flags and directories with concise stderr', root => {
  const file = write(root, 'file.txt', 'fixture');
  const cases = [
    [[root, '--unknown-option'], /--unknown-option/],
    [[root, '--mode', 'invalid'], /--mode/],
    [[root, '--os', 'invalid'], /--os/],
    [[root, '--timeout', '0'], /--timeout/],
    [[root, '--fail-on', 'invalid'], /--fail-on/],
    [[path.join(root, 'missing')], /目录不存在/],
    [[file], /目标是文件/],
  ];
  for (const [args, message] of cases) {
    const result = run(process.execPath, [cli, 'scan', ...args]);
    assert.equal(result.status, 1, result.stderr);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, message);
    assert.doesNotMatch(result.stderr, /\n\s+at\s|(?:Type|Syntax|Reference)Error/);
  }
});

temporaryTest('CLI merges extra findings and fails at the P0 threshold', root => {
  write(root, 'LICENSE', 'MIT');
  write(root, '.env', 'APP_MODE=development\n');
  const extra = write(root, 'extra.json', [{ ruleId: 'TEST_EXTRA', severity: 'P2', file: 'manual.txt' }]);
  const findings = cliJson(2, 'scan', root, '--extra', extra, '--fail-on', 'p0');
  assert.equal(finding(findings, 'REL_ENV_TRACKED', '.env').severity, 'P0-Blocker');
  finding(findings, 'TEST_EXTRA', 'manual.txt');
});

test('CLI scan reports zero findings for the clean package', () => {
  assert.deepEqual(cliJson(0, 'scan', cleanPackage), []);
});

temporaryTest('all skips host fuzzing with --no-exec or --container', root => {
  const marker = path.join(root, 'host-executed');
  write(root, 'package.json', { name: 'host-fuzz-fixture', version: '1.0.0', private: true, bin: './bin.mjs' });
  write(root, 'bin.mjs', 'import fs from "node:fs";\nfs.writeFileSync(' + JSON.stringify(marker) + ', "executed");\n');
  write(root, '.badtest.json', {
    configFiles: ['config.json'], lifecycleCmd: [process.execPath, 'bin.mjs'],
  });
  for (const command of ['fuzz', 'config-torture', 'lifecycle']) {
    const skipped = cliJson(0, command, root, '--cmd', process.execPath, '--args', 'bin.mjs', '--no-exec');
    assert.deepEqual([skipped.casesRun, skipped.passed, skipped.skipped, skipped.reason, skipped.findings],
      [0, 0, true, '已指定 --no-exec', []]);
    const discovered = cliJson(0, command, root, '--no-exec');
    assert.equal(discovered.skipped, true);
  }
  const skipped = cliJson(0, 'all', root, '--format', 'json', '--no-exec');
  assert.deepEqual([skipped.fuzz, skipped.configTorture, skipped.lifecycle], [[], [], []]);
  assert.deepEqual(skipped.coverage.uncoveredEntrypoints.filter(({ reason }) => reason === '已指定 --no-exec')
    .map(({ entry }) => entry), ['fuzz', 'config-torture', 'lifecycle']);
  assert.equal(fs.existsSync(marker), false);
  fs.unlinkSync(path.join(root, '.badtest.json'));
  for (const flags of [['--no-exec'], ['--container']]) {
    const report = cliJson(0, 'all', root, '--format', 'json', '--timeout', '3000', ...flags);
    assert.deepEqual(report.fuzz, []);
    assert.equal(fs.existsSync(marker), false);
  }
});

temporaryTest('installers copy, replace, symlink and safely uninstall the plugin', root => {
  const installed = path.join(root, 'badtest');
  const linked = path.join(root, 'badtest-link');
  const unrelated = path.dirname(write(root, 'unrelated/keep.txt', 'keep'));
  const foreignManifest = write(root, 'unrelated/plugin.json', { name: 'other-plugin' });
  const installer = (script, dir, ...args) => run('sh', ['./' + script, '--dir', dir, ...args]);

  const first = installer('install.sh', installed);
  assert.equal(first.status, 0, first.stderr);
  for (const file of ['plugin.json', 'skills/badtest/SKILL.md']) {
    assert.ok(fs.statSync(path.join(installed, file)).isFile(), file);
  }
  for (const directory of ['tests', '.git']) {
    assert.equal(fs.existsSync(path.join(installed, directory)), false, directory);
  }
  const existing = installer('install.sh', installed);
  assert.notEqual(existing.status, 0);
  const forced = installer('install.sh', installed, '--force');
  assert.equal(forced.status, 0, forced.stderr);
  const symlink = installer('install.sh', linked, '--symlink');
  assert.equal(symlink.status, 0, symlink.stderr);
  assert.equal(fs.lstatSync(linked).isSymbolicLink(), true);
  const removed = installer('uninstall.sh', installed);
  assert.equal(removed.status, 0, removed.stderr);
  assert.equal(fs.existsSync(installed), false);
  const refused = installer('uninstall.sh', unrelated);
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /Refusing to remove/);
  const replacement = installer('install.sh', unrelated, '--force');
  assert.notEqual(replacement.status, 0);
  assert.match(replacement.stderr, /Refusing to replace/);
  assert.equal(JSON.parse(fs.readFileSync(foreignManifest, 'utf8')).name, 'other-plugin');
  assert.equal(fs.readFileSync(path.join(unrelated, 'keep.txt'), 'utf8'), 'keep');
}, { skip: isWindows });

temporaryTest('POSIX installer copies only whitelisted bundle items', root => {
  const manifest = write(root, 'source/plugin.json', { name: 'badtest' });
  const script = path.join(path.dirname(manifest), 'install.sh');
  fs.copyFileSync(path.join(repo, 'install.sh'), script);
  write(root, 'source/.env', 'FIXTURE=value\n');
  write(root, 'source/package.json', { name: 'badtest' });
  const target = path.join(root, 'installed');
  const result = run('sh', [script, '--dir', target]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(fs.readdirSync(target).sort(), ['install.sh', 'package.json', 'plugin.json']);
}, { skip: isWindows });

temporaryTest('CLI resolves project-relative files in all runner arguments', root => {
  write(root, 'fixtures/input.txt', 'payload');
  write(root, 'scripts/runner.cjs', [
    'const fs = require("node:fs");',
    'if (fs.readFileSync(process.argv[2], "utf8") !== "payload") process.exit(1);',
    'fs.writeFileSync(process.argv[2] + ".visited", "resolved");',
    'const arg = process.argv[3];',
    'if (arg === "--help") console.log("runner help");',
    'if (arg === "--version") console.log("0.3.0");',
    'if (arg === "--badtest-nonexistent-flag-xyz") { console.error("Unknown option"); process.exit(2); }',
  ].join('\n'));
  const args = ['--cmd', process.execPath, '--args', 'scripts/runner.cjs,fixtures/input.txt'];
  const fuzz = cliJson(0, 'fuzz', root, '--mode', 'quick', ...args);
  assert.ok(fuzz.casesRun > 0);
  const visited = path.join(root, 'fixtures/input.txt.visited');
  assert.ok(fs.existsSync(visited), JSON.stringify(fuzz.findings));
  assert.equal(fs.readFileSync(visited, 'utf8'), 'resolved');
  assert.equal(cliJson(0, 'lifecycle', root, '--repeat', '1', ...args).passed, 1);
  const direct = cliJson(0, 'config-torture', root, '--mode', 'quick', ...args);
  assert.ok(direct.casesRun > 0);
  assert.equal(direct.passed, direct.casesRun);
  if (!isWindows) {
    const runner = write(root, 'scripts/run', '#!/bin/sh\nexec "$1" "$2" "$3"\n');
    fs.chmodSync(runner, 0o755);
    const commandArgs = [process.execPath, 'scripts/runner.cjs', 'fixtures/input.txt'].join(',');
    assert.equal(cliJson(0, 'lifecycle', root, '--repeat', '1', '--cmd', 'scripts/run', '--args', commandArgs).passed, 1);
  }
});

temporaryTest('sandbox and explicit runners inherit only opted-in variables and isolate user directories', async root => {
  const keys = ['BADTEST_FIXTURE_HOST', 'BADTEST_FIXTURE_CONFIG', 'BADTEST_FIXTURE_FLAG'];
  const previous = keys.map(key => process.env[key]);
  try {
    for (const key of keys) process.env[key] = key;
    const directories = ['HOME', 'USERPROFILE', 'XDG_CONFIG_HOME', 'APPDATA', 'LOCALAPPDATA', 'TMPDIR', 'TEMP', 'TMP'];
    const env = buildIsolatedEnv(root, [keys[1], 'BADTEST=INVALID', 'HOME']);
    assert.equal(env[keys[0]], undefined);
    assert.equal(env[keys[1]], keys[1]);
    for (const name of directories) {
      assert.equal(path.dirname(env[name]), root);
      assert.ok(fs.statSync(env[name]).isDirectory());
    }
    write(root, 'verify.mjs', [
      'import assert from "node:assert/strict";',
      'import fs from "node:fs";',
      'import path from "node:path";',
      'assert.equal(process.env.BADTEST_FIXTURE_HOST, undefined);',
      'assert.equal(process.env.BADTEST_FIXTURE_CONFIG, "BADTEST_FIXTURE_CONFIG");',
      'assert.equal(process.env.BADTEST_FIXTURE_FLAG, "BADTEST_FIXTURE_FLAG");',
      'for (const name of ' + JSON.stringify(directories) + ') {',
      '  const value = process.env[name];',
      '  assert.ok(fs.statSync(value).isDirectory());',
      '  assert.ok([process.cwd(), path.dirname(process.cwd())].includes(path.dirname(fs.realpathSync(value))));',
      '}',
    ].join('\n'));
    write(root, '.badtest.json', {
      allowEnv: [keys[1]], testCmd: [process.execPath, 'verify.mjs'],
    });
    const sandbox = cliJson(0, 'sandbox', root, '--allow-env', keys[2]);
    assert.equal(sandbox.checks.find(check => check.name === 'verifyCmd').passed, true, JSON.stringify(sandbox.findings));
    const life = cliJson(0, 'lifecycle', root, '--cmd', process.execPath, '--args', 'verify.mjs',
      '--repeat', '1', '--allow-env', keys[2]);
    assert.equal(life.passed, 1, JSON.stringify(life.findings));
    for (const [flag, value] of [['--allow-env', 'BADTEST_VALID,'], ['--expect-write-key', 'writes.{id},writes']]) {
      const result = run(process.execPath, [cli, 'lifecycle', root, flag, value, '--no-exec']);
      assert.equal(result.status, 1);
      assert.ok(result.stderr.includes(flag));
    }
  } finally {
    for (const [index, key] of keys.entries()) {
      if (previous[index] === undefined) delete process.env[key];
      else process.env[key] = previous[index];
    }
  }
});

temporaryTest('empty pytest runs are capability blockers', async root => {
  const script = write(root, 'pytest-stub.cjs', 'console.log(process.argv[3]); process.exit(Number(process.argv[2]));');
  for (const [code, message] of [['5', ''], ['1', 'collected 0 items']]) {
    const sandbox = await runSandbox(root, {
      entrypoints: { pythonTests: ['pytest.ini'] },
      tooling: { pytestCmd: [process.execPath, script, code, message] },
    });
    const check = sandbox.checks.find(item => item.name === 'pytest');
    assert.deepEqual([check.passed, check.blocker, check.empty, check.exitCode, check.collected],
      [false, true, true, Number(code), 0]);
    assert.equal(sandbox.executedEntrypoints.includes('pytest'), false);
    const empty = finding(sandbox.findings, 'TEST_SUITE_EMPTY');
    assert.deepEqual([empty.severity, empty.category, empty.status], ['P2-Major', 'FOOLPROOF', 'CAPABILITY_BLOCKER']);
    assert.equal(sandbox.findings.some(item => item.ruleId === 'TEST_SUITE_FAILED'), false);
    assert.ok(sandbox.skippedEntrypoints.some(({ entry }) => entry === 'pytest'));
    const report = buildReportData({ recon: {}, sandbox, targetOs: [sandbox.hostOs] });
    assert.deepEqual(report.coverage.nativeTestedOs, []);
    assert.equal(report.osMatrix[sandbox.hostOs].status, 'CAPABILITY_BLOCKER');
  }
});

temporaryTest('unavailable dynamic commands are blockers without behavioral failures', async root => {
  const missing = path.join(root, 'missing');
  const options = { mode: 'quick', repeat: 2 };
  const results = await Promise.all([
    fuzzCli(missing, [], options), tortureConfig(missing, [], options), runLifecycle(missing, [], options),
  ]);
  const hostOs = results[0].hostOs;
  for (const result of results) {
    assert.equal(result.blocker, true);
    assert.equal(result.passed, 0);
    assert.ok(result.findings.length > 0);
    for (const item of result.findings) {
      assert.deepEqual([item.severity, item.category, item.status], ['P2-Major', 'FOOLPROOF', 'CAPABILITY_BLOCKER']);
      assert.match(item.evidence, /ENOENT/);
    }
  }
  assert.equal(results[2].rounds.length, 1);
  assert.equal(results[2].spawnErrors, 1);
  const [fuzz, configTorture, lifecycle] = results.map(result => [result]);
  const report = buildReportData({ recon: {}, targetOs: [hostOs], fuzz, configTorture, lifecycle });
  assert.deepEqual(report.coverage.nativeTestedOs, []);
  assert.equal(report.osMatrix[hostOs].testedLocally, false);
  assert.equal(report.osMatrix[hostOs].syntaxCheckedLocally, false);
  assert.equal(report.osMatrix[hostOs].status, 'CAPABILITY_BLOCKER');
});

temporaryTest('config write templates identify missing instances and modified-only coverage', root => {
  write(root, 'write-config.mjs', [
    'import fs from "node:fs";',
    'const { BADTEST_CONFIG_FILE: file, BADTEST_INSTANCE_ID: id } = process.env;',
    'if (id === "1") fs.writeFileSync(file, JSON.stringify({',
    '  custom: { 1: true, 2: true, 3: true },',
    '  runs: { 1: { ids: [{ id }] }, 2: { ids: ["1"] } },',
    '}));',
  ].join('\n'));
  write(root, '.badtest.json', {
    startCmd: [process.execPath, 'write-config.mjs'], configFiles: ['config.json'], expectWriteKeys: 'custom.{id}',
  });
  for (const command of ['config-torture', 'all']) {
    const data = cliJson(0, command, root, '--format', 'json', '--expect-write-key', 'runs.{id}.ids[]');
    const result = command === 'all' ? data.configTorture[0] : data;
    assert.deepEqual(result.configIntegrity[0].missingInstances, ['2', '3']);
    assert.equal(result.configIntegrity[0].verificationLevel, 'per-instance');
    assert.match(finding(result.findings, 'FOOL_CONFIG_LOST_UPDATE').evidence, /缺少实例 2, 3$/);
  }
  write(root, '.badtest.json', {
    startCmd: [process.execPath, 'write-config.mjs'], configFiles: ['config.json'], expectWrite: true,
  });
  const report = cliJson(0, 'all', root, '--format', 'json');
  assert.equal(report.configTorture[0].configIntegrity[0].verificationLevel, 'modified-only');
  assert.ok(report.coverage.uncoveredEntrypoints.some(({ entry }) => entry === 'config-torture:config.json:per-instance-write'));
  assert.match(renderMarkdownReport(report), /config\.json · 仅文件变化/);
});

temporaryTest('project config reports schema errors for every invalid declared field', root => {
  const fields = {
    testCmd: ' ', buildCmd: [], startCmd: ['node', 1], lifecycleCmd: ['node', ' '],
    configFiles: ['ok.json', null, 1, '/absolute.json', 'C:\\absolute.json', 'config/../settings.json'],
    timeoutMs: 2147483648, expectWrite: 'true', allowGracefulReject: 1,
    allowEnv: ['WITH-HYPHEN'], expectWriteKeys: ['writes.{id}', 'writes'],
  };
  write(root, '.badtest.json', fields);
  const recon = runRecon(root);
  assert.equal(recon.projectConfig.valid, false);
  assert.equal(recon.projectConfig.validationErrors.length, Object.keys(fields).length);
  const invalid = finding(runPreflight(root, recon).findings, 'CONFIG_INVALID_SCHEMA', '.badtest.json');
  assert.deepEqual([invalid.severity, invalid.category, invalid.status], ['P1-Critical', 'PACKAGING', 'STATIC_DEFECT']);
  for (const key of Object.keys(fields)) assert.ok(invalid.evidence.includes(key));
  for (const value of [null, 123, '/absolute.json', 'C:\\absolute.json', 'config/../settings.json', ' ']) {
    write(root, '.badtest.json', { configFiles: [value] });
    assert.equal(runRecon(root).projectConfig.valid, false);
  }
  write(root, '.badtest.json', { testCmd: ' node --version ', timeoutMs: 2147483647, expectWrite: false });
  assert.equal(runRecon(root).projectConfig.data.testCmd, 'node --version');
});

temporaryTest('preflight checks relative verify command paths against the project', root => {
  write(root, 'scripts/verify', '');
  for (const [command, passed] of [['./missing', false], ['./scripts', false], ['./scripts/verify', true]]) {
    const result = runPreflight(root, {}, { verifyCmd: [command] });
    assert.equal(result.checks.find(check => check.name === 'verify command').passed, passed);
    assert.equal(result.ok, passed);
  }
});

temporaryTest('all reports missing config runners and uses explicit or configured write expectations', root => {
  write(root, '.badtest.json', { configFiles: ['settings.json'], startCmd: ['./missing'] });
  const skipped = cliJson(0, 'all', root, '--format', 'json');
  assert.deepEqual(skipped.configTorture, []);
  assert.ok(skipped.coverage.uncoveredEntrypoints.some(({ entry, reason }) =>
    entry === 'config-torture' && reason === '已声明 configFiles 但缺少 startCmd / --cmd 或可执行 bin'));
  write(root, 'config/actual.json', { port: 8080, nested: { key: 'kept' } });
  write(root, 'runner.mjs', [
    'import fs from "node:fs";',
    'const file = "config/actual.json";',
    'let data;',
    'try { data = JSON.parse(fs.readFileSync(file)); } catch { process.exit(0); }',
    'if (data.port === "not-a-number" || Array.isArray(data)) process.exit(0);',
    'if (data.port !== 8080 || data.nested?.key !== "kept") process.exit(3);',
    'if (process.env.BADTEST_INSTANCE_ID && (!data.badtest_seed || !data.writes)) process.exit(4);',
  ].join('\n'));
  const args = ['--cmd', process.execPath, '--args', 'runner.mjs', '--config-file', 'config/actual.json'];
  const baseline = cliJson(0, 'all', root, '--format', 'json', ...args).configTorture[0];
  assert.equal(baseline.casesRun, isWindows ? 7 : 8);
  assert.equal(baseline.passed, baseline.casesRun);
  assert.equal(baseline.configIntegrity[0].modified, false);
  const direct = cliJson(0, 'config-torture', root, ...args, '--expect-write');
  assert.match(finding(direct.findings, 'FOOL_CONFIG_LOST_UPDATE').evidence, /配置内容与初始值相同/);
  assert.equal(direct.passed, direct.casesRun - 1);
  const explicit = cliJson(0, 'all', root, '--format', 'json', ...args, '--expect-write');
  finding(explicit.findings, 'FOOL_CONFIG_LOST_UPDATE');
  write(root, '.badtest.json', {
    startCmd: [process.execPath, 'runner.mjs'], configFiles: ['config/actual.json'], expectWrite: true,
  });
  finding(cliJson(0, 'all', root, '--format', 'json').findings, 'FOOL_CONFIG_LOST_UPDATE');
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(root, 'config/actual.json'), 'utf8')),
    { port: 8080, nested: { key: 'kept' } });
});

temporaryTest('sandbox defaults shebang-free .bash syntax checks to bash', async root => {
  write(root, 'broken.bash', 'if true; then\n');
  const sandbox = await runSandbox(root, {}, { noExec: true });
  assert.deepEqual(sandbox.checks.find(check => check.file === 'broken.bash'),
    { name: 'bash -n', file: 'broken.bash', passed: false });
  finding(sandbox.findings, 'BUG_SHELL_SYNTAX', 'broken.bash');
}, { skip: isWindows || !commandExists('bash') });

temporaryTest('sandbox checks Python syntax across chunks and reports the file cap', async root => {
  for (let index = 0; index < 1001; index++) {
    write(root, 'code-' + String(index).padStart(4, '0') + '.py', index === 101 ? 'def invalid(:\n' : 'value = 1\n');
  }
  const pythonBin = commandExists('python3') ? 'python3' : 'python';
  const sandbox = await runSandbox(root, { languages: ['Python'], tooling: { pythonBin } }, { noExec: true });
  const { reason, ...check } = sandbox.checks.find(point => point.name === 'py_compile');
  assert.deepEqual(check, { name: 'py_compile', passed: false, checked: 1000, total: 1001, truncated: true });
  assert.ok(reason);
  finding(sandbox.findings, 'BUG_PYTHON_SYNTAX', 'code-0101.py');
  assert.ok(sandbox.skippedEntrypoints.some(({ entry, reason: detail }) =>
    entry === 'py_compile' && detail.includes('1000/1001')));
}, { skip: !commandExists('python3') && !commandExists('python') });

temporaryTest('workspace npm tests are listed separately and reported as skipped', async root => {
  write(root, 'package.json', { private: true, workspaces: ['packages/*'], scripts: { test: 'node --version' } });
  write(root, 'packages/tool/package.json', { name: 'tool', scripts: { test: 'node --version' } });
  const recon = runRecon(root);
  assert.deepEqual(recon.entrypoints.testCommands.find(({ cwd }) => cwd), {
    id: 'npm-test:packages/tool', label: 'packages/tool npm test', cmd: 'npm', args: ['test'],
    cwd: 'packages/tool', source: 'packages/tool/package.json',
  });
  const result = await runSandbox(root, recon, { verifyCmd: [process.execPath, '--version'] });
  assert.ok(result.executedEntrypoints.includes('verifyCmd'));
  assert.ok(result.skippedEntrypoints.some(({ entry, reason }) =>
    entry === 'packages/tool npm test' && reason === '未在沙盒自动运行工作区子包测试'));
});

test('CI runs pytest for discovered Python tests or an available pytest tool', () => {
  for (const recon of [{ entrypoints: { pythonTests: ['tests/test_main.py'] } }, { tooling: { hasPytest: true } }]) {
    const yaml = generateCiMatrixYaml({ ...recon, languages: ['Python'], manifests: ['requirements.txt', 'requirements-dev.txt'] });
    assert.match(yaml, /pip install -r requirements\.txt/);
    assert.match(yaml, /pip install -r requirements-dev\.txt/);
    assert.match(yaml, /pip install pytest/);
    assert.match(yaml, /pytest -q/);
    assert.doesNotMatch(yaml, /unittest discover/);
  }
  assert.doesNotMatch(generateCiMatrixYaml({ languages: ['JavaScript'], tooling: { hasPytest: true } }), /setup-python|pytest/);
});

temporaryTest('claims tracks README shell cwd and validates Markdown anchors outside fences', root => {
  write(root, 'sub/run.mjs', '');
  write(root, 'root.mjs', '');
  write(root, 'docs/guide.md', '## *Café* `code_name`\n## *Café* `code_name`\n~~~md\n## Hidden\n~~~\n');
  write(root, 'README.md', [
    '# Main page', '[Present](#main-page)', '[Missing](#missing)',
    '[First](docs/guide.md#caf%C3%A9-code_name)', '[Duplicate](docs/guide.md#caf%C3%A9-code_name-1)',
    '[Fenced](docs/guide.md#hidden)',
    '```sh', 'cd sub', 'node run.mjs', 'node root.mjs', '```',
    '```sh', 'cd sub && node run.mjs', 'cd "$DIR"', 'node unknown.mjs', '```',
    '```sh', 'node run.mjs', '```',
  ].join('\n'));
  const { findings } = extractClaims(root, {}, walkRepo(root));
  assert.deepEqual(findings.filter(({ ruleId }) => ruleId === 'CLAIM_MISSING_ENTRY').map(({ evidence }) => evidence),
    ['run.mjs']);
  const anchors = findings.filter(({ ruleId }) => ruleId === 'CLAIM_BROKEN_ANCHOR');
  assert.deepEqual(anchors.map(({ evidence, severity, category, status }) => [evidence, severity, category, status]),
    ['#missing', 'docs/guide.md#hidden'].map(evidence => [evidence, 'P2-Major', 'BUG', 'STATIC_DEFECT']));
});

temporaryTest('claims parses manifests beyond one MiB and reports truncation separately', root => {
  const manifest = write(root, 'package.json', { name: 'large', description: 'x'.repeat(1024 * 1024) });
  assert.equal(readJsonSafe(manifest).ok, true);
  assert.equal(readJsonSafe(manifest, 1024).truncated, true);
  assert.deepEqual(extractClaims(root, {}, walkRepo(root)).findings, []);
  write(root, 'package.json', { name: 'too-large', description: 'x'.repeat(8 * 1024 * 1024) });
  const { findings } = extractClaims(root, {}, walkRepo(root));
  assert.equal(findings.length, 1);
  const large = finding(findings, 'MANIFEST_TOO_LARGE', 'package.json');
  assert.deepEqual([large.severity, large.category, large.status], ['P2-Major', 'PACKAGING', 'CAPABILITY_BLOCKER']);
});

temporaryTest('mutation checks the baseline and detects weak and strong tests in a copy', async root => {
  const source = [
    'export function qualifies(value) {',
    '  /* return false',
    '     const ignored = 8 >= 4; */',
    '  const text = "return true >= false";',
    '  return value >= 5;',
    '}',
    '',
  ].join('\r\n');
  const production = write(root, 'src/threshold.mjs', source);
  const testCmd = [process.execPath, 'tests/suite.mjs'];
  const recon = { projectConfig: { data: { testCmd } } };
  write(root, 'tests/suite.mjs', 'import "../src/threshold.mjs";\n');
  const candidates = findMutants(root, walkRepo(root));
  assert.deepEqual(candidates.map(({ file, line, mutated }) => [file, line, mutated]),
    [['src/threshold.mjs', 5, '  return value > 5;']]);

  const blocked = await runMutationCheck(root, {});
  assert.equal(blocked.blocker, true);
  finding(blocked.findings, 'MUTATION_NO_TEST_CMD');

  const weak = await runMutationCheck(root, recon);
  assert.equal(weak.baselinePassed, true);
  assert.equal(weak.score, 0);
  assert.equal(weak.mutants[0].status, 'SURVIVED');
  finding(weak.findings, 'MUTATION_SURVIVED', 'src/threshold.mjs');

  write(root, 'tests/suite.mjs', [
    'import assert from "node:assert/strict";',
    'import { qualifies } from "../src/threshold.mjs";',
    'assert.equal(qualifies(5), true);',
  ].join('\n'));
  const strong = await runMutationCheck(root, recon);
  assert.equal(strong.score, 100);
  assert.equal(strong.mutants[0].status, 'KILLED');
  assert.deepEqual(strong.findings, []);
  assert.equal(fs.readFileSync(production, 'utf8'), source);

  write(root, 'tests/suite.mjs', 'process.exitCode = 1;\n');
  const failed = await runMutationCheck(root, recon);
  assert.deepEqual([failed.executed, failed.baselinePassed, failed.score, failed.mutants, failed.findings],
    [true, false, null, [], []]);
});

temporaryTest('mutate no-exec never launches the configured test command', root => {
  const marker = path.join(root, 'launch-marker');
  write(root, '.badtest.json', { testCmd: [process.execPath, 'tests/suite.mjs'] });
  write(root, 'tests/suite.mjs', 'import fs from "node:fs";\nfs.appendFileSync(' + JSON.stringify(marker) + ', "ran");\n');
  const skipped = cliJson(0, 'mutate', root, '--no-exec', '--max-mutants', '1');
  assert.deepEqual([skipped.executed, skipped.skipped, skipped.reason, skipped.total, skipped.mutants],
    [false, true, '已指定 --no-exec', 0, []]);
  const all = cliJson(0, 'all', root, '--mode', 'quick', '--mutate', '--no-exec', '--format', 'json');
  assert.equal(all.mutation, null);
  assert.ok(all.coverage.uncoveredEntrypoints.some(({ entry, reason }) => entry === 'mutate' && reason === skipped.reason));
  assert.equal(fs.existsSync(marker), false);
});

test('GUI probe detects overflow, clipped and occluded controls, missing labels and broken images', () => {
  const probe = fileURLToPath(new URL('../skills/badtest/resources/gui-torture-probe.js', import.meta.url));
  const syntax = run(process.execPath, ['--check', probe]);
  assert.equal(syntax.status, 0, syntax.stderr);
  const rect = (left, top, right, bottom) => ({ left, top, right, bottom, width: right - left, height: bottom - top });
  const element = (tagName, id, bounds, properties = {}) => ({
    tagName, id, getBoundingClientRect: () => bounds, getAttribute: () => null, contains: () => false, ...properties,
  });
  const clipper = element('DIV', 'clipper', rect(5, 5, 23, 40), { style: { overflow: 'hidden' } });
  const button = element('BUTTON', 'button', rect(10, 10, 30, 30), { parentElement: clipper });
  const outside = element('BUTTON', 'outside', rect(95, 50, 110, 60), { innerText: 'Next' });
  const overlay = element('DIV', 'overlay', rect(10, 10, 30, 30));
  const img = element('IMG', 'image', null, { complete: true, naturalWidth: 0, currentSrc: '/missing.png' });
  const result = runInNewContext(fs.readFileSync(probe, 'utf8'), {
    window: { innerWidth: 100, innerHeight: 80, getComputedStyle: node => node.style ?? {} },
    document: {
      documentElement: { scrollWidth: 110 },
      querySelectorAll: selector => selector === 'img' ? [img] : [button, outside],
      elementFromPoint: () => overlay,
    },
  });
  const plain = JSON.parse(JSON.stringify(result));
  assert.deepEqual(plain.viewport, { width: 100, height: 80 });
  assert.deepEqual(plain.summary, {
    horizontalOverflow: true, clippedControls: 2, occludedControls: 1, unlabeledControls: 1, brokenImages: 1,
  });
  assert.deepEqual(plain.clippedControls.map(({ id }) => id), ['button', 'outside']);
  assert.equal(plain.occludedControls[0].occludedBy.id, 'overlay');
  assert.equal(plain.unlabeledControls[0].id, 'button');
  assert.equal(plain.brokenImages[0].src, '/missing.png');
});

temporaryTest('report renders hostile environment and dynamic results and reloads HTTP and mutation data', root => {
  const report = buildReportData({
    recon: {},
    sandbox: { checks: [], hostileEnv: { hostilePath: true,
      readonlySource: { executed: true, passed: true }, localeTz: [{ profile: 'UTC', passed: true }],
      caseSensitive: { executed: false, passed: false, reason: '文件系统受限' },
    } },
    fuzzHttp: [{ target: 'http://127.0.0.1:3000', hostOs: 'linux', passed: 0, casesRun: 1, blocker: true, findings: [
      { ruleId: 'HTTP_SERVER_UNREACHABLE', severity: 'P2-Major', status: 'CAPABILITY_BLOCKER', evidence: 'ECONNREFUSED' },
    ] }],
    lifecycle: [{ target: 'app', hostOs: 'macos', passed: 2, casesRun: 2, crashRecovery: {
      executed: true, recovered: false, staleLocksBeforeRestart: ['app.lock'],
    }, rounds: [
      { round: 1, code: 0, durationMs: 1, diskBytes: 10, staleLocks: [] },
      { round: 2, code: 0, durationMs: 1, diskBytes: 30, staleLocks: ['app.lock'] },
    ] }],
    mutation: { hostOs: 'windows', executed: true, total: 2, killed: 1, survived: 1, score: 50, findings: [
      { ruleId: 'MUTATION_SURVIVED', severity: 'P2-Major', status: 'VERIFIED_FAIL', file: 'src/threshold.mjs' },
    ] },
  });
  const input = write(root, 'report.json', report);
  const loaded = cliJson(0, 'report', root, '--input', input, '--format', 'json');
  assert.deepEqual(loaded.fuzzHttp, report.fuzzHttp);
  assert.deepEqual(loaded.mutation, report.mutation);
  assert.deepEqual(finding(loaded.findings, 'MUTATION_SURVIVED').os, ['windows']);
  assert.ok(loaded.coverage.executedEntrypoints.includes('mutate'));
  assert.equal(loaded.osMatrix.windows.testedLocally, true);
  const markdown = renderMarkdownReport(loaded);
  for (const label of ['毒路径 已启用', '只读源码 通过', '区域与时区 UTC 通过', '大小写敏感 未运行',
    'HTTP 测试 http://127.0.0.1:3000 · 0/1 项通过 · 阻塞 ECONNREFUSED', '崩溃恢复 · 未通过',
    '末轮残留锁 · app.lock', '磁盘用量 · 10 → 30 字节', '1/2 个变异被捕获 · 变异分 50%']) {
    assert.ok(markdown.includes(label), label);
  }
});

test('dogfood reports no P0 or P1 findings and no findings outside tests', () => {
  const report = cliJson(0, 'all', '.', '--mode', 'standard', '--format', 'json');
  const unexpected = report.findings.filter(item =>
    ['P0-Blocker', 'P1-Critical'].includes(item.severity) || !item.file?.startsWith('tests/'));
  assert.deepEqual(unexpected.map(({ ruleId, file, line, severity }) => ({ ruleId, file, line, severity })), []);
  assert.equal(report.counts.P0, 0);
  assert.equal(report.counts.P1, 0);
});
