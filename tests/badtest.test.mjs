import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { extractClaims } from '../skills/badtest/scripts/lib/claims.mjs';
import { tortureConfig } from '../skills/badtest/scripts/lib/config-torture.mjs';
import { captureHangForensics } from '../skills/badtest/scripts/lib/forensics.mjs';
import { isRuleSuppressed, walkRepo } from '../skills/badtest/scripts/lib/fs-walk.mjs';
import { fuzzCli } from '../skills/badtest/scripts/lib/fuzz-cli.mjs';
import { runLifecycle } from '../skills/badtest/scripts/lib/lifecycle.mjs';
import { runPreflight } from '../skills/badtest/scripts/lib/preflight.mjs';
import { runRecon } from '../skills/badtest/scripts/lib/recon.mjs';
import { buildReportData, computeVerdict, deduplicateFindings, generateCiMatrixYaml, renderMarkdownReport, writeReports } from '../skills/badtest/scripts/lib/report.mjs';
import { scanOsRules } from '../skills/badtest/scripts/lib/rules-os.mjs';
import { scanReleaseRules } from '../skills/badtest/scripts/lib/rules-release.mjs';
import { runSandbox } from '../skills/badtest/scripts/lib/sandbox.mjs';
import { commandExists, detectPlatformGuard, maskSecret, parseInlineIgnores, readJsonSafe } from '../skills/badtest/scripts/lib/utils.mjs';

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
  test(name, options, async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-test-'));
    try {
      await run(root);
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
  assert.deepEqual(readJsonSafe(valid), { ok: true, data: { url: 'https://example.test', list: [1] }, error: null });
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
  assert.deepEqual(corrupted.configIntegrity, [{ file: 'config.json', exists: true, validJson: false, modified: true, size: 1 }]);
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
  assert.deepEqual(recon.projectConfig, { exists: true, valid: true, error: null, data: config });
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
  assert.ok(syntax.coverage.uncoveredEntrypoints.some(({ entry }) => entry === 'runtime-tests'));
  assert.notEqual(syntax.osMatrix.linux.status, 'VERIFIED_PASS');
  const failed = buildReportData({
    recon: {}, targetOs: ['linux'],
    sandbox: { hostOs: 'linux', checks: [{ passed: false }], executedEntrypoints: ['pytest'] },
  });
  assert.deepEqual(failed.coverage.nativeTestedOs, ['linux']);
  assert.deepEqual(failed.coverage.staticOrSimulatedOs, []);
  assert.equal(failed.osMatrix.linux.status, 'VERIFIED_FAIL');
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

test('dogfood reports no P0 or P1 findings and no findings outside tests', () => {
  const report = cliJson(0, 'all', '.', '--mode', 'standard', '--format', 'json');
  const unexpected = report.findings.filter(item =>
    ['P0-Blocker', 'P1-Critical'].includes(item.severity) || !item.file?.startsWith('tests/'));
  assert.deepEqual(unexpected.map(({ ruleId, file, line, severity }) => ({ ruleId, file, line, severity })), []);
  assert.equal(report.counts.P0, 0);
  assert.equal(report.counts.P1, 0);
});
