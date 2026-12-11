import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const severities = ['P0-Blocker', 'P1-Critical', 'P2-Major', 'P3-Minor'];
const shortSeverity = {
  P0: 'P0-Blocker', 'P0-Blocker': 'P0-Blocker',
  P1: 'P1-Critical', 'P1-Critical': 'P1-Critical',
  P2: 'P2-Major', 'P2-Major': 'P2-Major',
  P3: 'P3-Minor', 'P3-Minor': 'P3-Minor',
};
const sevKey = (sev) => (shortSeverity[sev] || 'P3-Minor').slice(0, 2);
export const normalizeSeverity = (sev) => shortSeverity[sev] ?? 'P3-Minor';
const statuses = ['VERIFIED_FAIL', 'CAPABILITY_BLOCKER', 'STATIC_DEFECT', 'UNVERIFIED_NEEDS_OS'];
const allOs = ['macos', 'windows', 'linux'];
const rank = (values, value) => values.includes(value) ? values.indexOf(value) : values.length;
const isSyntaxOnly = (entry) => /^(?:py_compile|node --(?:check|version)|(?:ba|z)?sh -n|PyInstaller \.spec)/i.test(entry);

export function deduplicateFindings(findings) {
  const unique = new Map();
  for (const raw of findings) {
    const finding = { ...raw, severity: normalizeSeverity(raw.severity) };
    const { ruleId, file, line, evidence, repro } = finding;
    const key = JSON.stringify([ruleId, file, line, String(evidence ?? ''), String(repro ?? ''),
      finding.severity, finding.confidence, finding.status]);
    const previous = unique.get(key);
    if (!previous) {
      unique.set(key, { ...finding });
      continue;
    }
    unique.set(key, {
      ...previous,
      os: previous.os?.length && finding.os?.length ? [...new Set([...previous.os, ...finding.os])] : [],
    });
  }

  return [...unique.values()].sort((left, right) =>
    rank(severities, left.severity) - rank(severities, right.severity) ||
    rank(statuses, left.status) - rank(statuses, right.status) ||
    String(left.file ?? '').localeCompare(String(right.file ?? '')) ||
    (left.line ?? 0) - (right.line ?? 0)
  ).map((finding, index) => ({ ...finding, id: 'BT-' + String(index + 1).padStart(3, '0') }));
}

function runFindings(runs) {
  return runs.flatMap(({ findings = [], hostOs }) => findings.map(finding =>
    hostOs && !finding.os?.length ? { ...finding, os: [hostOs] } : finding));
}

export function computeVerdict(findings, recon, opts = {}) {
  const { preflight = null, sandbox, fuzz = [], fuzzHttp = [], configTorture = [], lifecycle = [], mutation = null,
    targetOs = allOs, extraSkipped = [] } = opts;
  const additionalFindings = [...(preflight?.findings ?? []), ...lifecycle.flatMap((item) => item.findings ?? []),
    ...runFindings(fuzzHttp), ...runFindings(mutation ? [mutation] : [])];
  if (additionalFindings.length) findings = deduplicateFindings([...findings, ...additionalFindings]);
  const counts = { P0: 0, P1: 0, P2: 0, P3: 0, byCategory: Object.create(null) };
  for (const raw of findings) {
    const key = sevKey(raw.severity);
    counts[key]++;
    const category = raw.category ?? 'OTHER';
    counts.byCategory[category] = (counts.byCategory[category] ?? 0) + 1;
  }
  const { P0, P1, P2, P3 } = counts;
  const score = Math.max(0, Math.min(100, 100 - P0 * 25 - P1 * 10 - P2 * 3 - P3));
  const localOs = sandbox?.hostOs ??
    ({ darwin: 'macos', win32: 'windows', linux: 'linux' }[recon.host?.platform ?? process.platform] || 'linux');
  const localChecks = sandbox?.checks ?? [];
  const sandboxEntrypoints = sandbox?.executedEntrypoints ?? [];
  const isBlockerOnly = item => item.blocker === true && item.passed === 0;
  const wasExecuted = item => item.casesRun > 0 && !isBlockerOnly(item);
  const executedFuzz = fuzz.filter(wasExecuted);
  const executedHttpFuzz = fuzzHttp.filter(wasExecuted);
  const executedConfigTorture = configTorture.filter(wasExecuted);
  const executedLifecycle = lifecycle.filter(wasExecuted);
  const dynamicRuns = [...executedFuzz, ...executedHttpFuzz, ...executedConfigTorture, ...executedLifecycle];
  const executedMutation = mutation?.executed && mutation.total > 0;
  if (executedMutation) dynamicRuns.push({ ...mutation, casesRun: mutation.total, passed: mutation.killed });
  const blockedRuns = [...fuzz, ...fuzzHttp, ...configTorture, ...lifecycle].filter(isBlockerOnly);
  const containerNonBehavioral = sandbox?.container?.checks?.some(item => item.passed && item.behavioral !== true);
  const uncoveredEntrypoints = [...(sandbox?.skippedEntrypoints ?? []), ...extraSkipped,
    ...configTorture.flatMap(item => item.uncovered ?? [])];
  if (mutation?.reason) uncoveredEntrypoints.push({ entry: 'mutate', reason: mutation.reason });
  let allBehavioral = targetOs.length > 0;
  let hasRuntimeEvidence = targetOs.includes('linux') && Boolean(containerNonBehavioral);
  let hasLocalFailureOrBlocker = false;
  const osMatrix = Object.fromEntries(targetOs.map((target) => {
    const checksOnOs = localChecks.filter(item => (item.hostOs ?? localOs) === target);
    const executedChecks = checksOnOs.filter(({ blocker }) => blocker !== true);
    const localBlockers = checksOnOs.length - executedChecks.length +
      blockedRuns.filter(item => (item.hostOs ?? localOs) === target).length;
    const runsOnOs = dynamicRuns.filter(item => (item.hostOs ?? localOs) === target);
    const executedOnOs = Boolean(executedChecks.length || runsOnOs.length);
    const failedOnOs = executedChecks.some(({ passed }) => !passed) ||
      runsOnOs.some(item => item.passed < item.casesRun ||
        item.findings?.some(finding => finding.status === 'VERIFIED_FAIL'));
    const hasBehavioralOnOs = runsOnOs.length > 0 || executedChecks.some(({ name }) =>
      name ? !isSyntaxOnly(name) : target === localOs && sandboxEntrypoints.some(entry => !isSyntaxOnly(entry)));
    const applicable = findings.filter(({ os }) => !os?.length || os.includes(target));
    const matrix = {
      testedLocally: hasBehavioralOnOs,
      syntaxCheckedLocally: executedOnOs && !hasBehavioralOnOs,
      testedInContainer: target === 'linux' && Boolean(sandbox?.container?.checks?.some(item =>
        item.passed && item.behavioral === true)),
      testedInCi: Boolean(opts.testedInCi?.includes(target)),
      configuredInCi: Boolean((recon.ci?.configuredOs ?? recon.ci?.testedOs)?.includes(target)),
      blockers: applicable.filter(({ status }) => status === 'CAPABILITY_BLOCKER').length,
      criticals: applicable.filter(({ severity }) => sevKey(severity) === 'P0').length,
      majors: applicable.filter(({ severity }) => sevKey(severity) === 'P1').length,
      minors: applicable.filter(({ severity }) => ['P2', 'P3'].includes(sevKey(severity))).length,
    };
    const hasBehavioral = hasBehavioralOnOs || matrix.testedInContainer || matrix.testedInCi;
    allBehavioral &&= hasBehavioral;
    hasRuntimeEvidence ||= executedOnOs || hasBehavioral;
    hasLocalFailureOrBlocker ||= failedOnOs || localBlockers > 0;
    if (executedOnOs && !hasBehavioral && !failedOnOs) {
      uncoveredEntrypoints.push({ entry: target + ':runtime-tests', reason: '仅执行语法或运行时探测，未运行功能或动态测试' });
    }
    matrix.blockers = Math.max(matrix.blockers, localBlockers);
    matrix.status = failedOnOs ? 'VERIFIED_FAIL' :
      statuses.slice(0, 3).find((status) => status === 'CAPABILITY_BLOCKER'
        ? matrix.blockers > 0 : applicable.some((item) => item.status === status)) ??
      (hasBehavioral ? 'VERIFIED_PASS' : 'UNVERIFIED_NEEDS_OS');
    return [target, matrix];
  }));

  const nativeTestedOs = targetOs.filter(target => {
    const row = osMatrix[target];
    return row.testedLocally || row.testedInContainer || row.testedInCi;
  });
  const syntaxOnlyOs = targetOs.filter(target => !nativeTestedOs.includes(target) &&
    (osMatrix[target].syntaxCheckedLocally || (target === 'linux' && containerNonBehavioral)));
  const staticOrSimulatedOs = targetOs.filter(target => !nativeTestedOs.includes(target) && !syntaxOnlyOs.includes(target));
  const executedEntrypoints = [...new Set([
    ...sandboxEntrypoints, ...executedFuzz.map(({ target }) => 'fuzz:' + target),
    ...executedHttpFuzz.map(({ target }) => 'fuzz-http:' + target),
    ...executedConfigTorture.map(({ target }) => 'config-torture:' + target),
    ...executedLifecycle.map(({ target }) => 'lifecycle:' + target),
    ...(executedMutation ? ['mutate'] : []),
  ])];
  uncoveredEntrypoints.push(...staticOrSimulatedOs.map(entry => ({ entry, reason: '仅静态检查或模拟验证' })));
  if (!executedEntrypoints.length && !hasRuntimeEvidence) {
    uncoveredEntrypoints.push({ entry: '动态入口', reason: '未运行动态入口' });
  }
  const level = !hasRuntimeEvidence && !executedEntrypoints.length ? 'STATIC_ONLY' :
    !allBehavioral || uncoveredEntrypoints.length ? 'PARTIAL' : 'FULL';
  const coverage = { level, nativeTestedOs, syntaxOnlyOs, staticOrSimulatedOs, executedEntrypoints, uncoveredEntrypoints };

  let verdict = 'GO (CLEAN)';
  const gateBlocked = findings.some(({ severity, status, confidence: certainty }) =>
    sevKey(severity) === 'P0' && (status === 'VERIFIED_FAIL' || certainty === 'HIGH'));
  if (gateBlocked) {
    verdict = 'NO-GO (BLOCKED)';
  } else if (P0 || P1) {
    verdict = 'CONDITIONAL GO (RISKY)';
  } else if (P2 || P3 || hasLocalFailureOrBlocker || level !== 'FULL') {
    verdict = 'GO (WITH WARNINGS)';
  }
  return { counts, score, osMatrix, verdict, gateBlocked, coverage };
}

export function generateCiMatrixYaml(recon) {
  const languages = new Set((recon.languages ?? []).map((language) => language.toLowerCase()));
  const steps = [];
  if (['javascript', 'typescript', 'node', 'node.js', 'js', 'ts'].some((language) => languages.has(language))) {
    steps.push('      - uses: actions/setup-node@v4', '        with:', '          node-version: 22',
      '      - run: npm install', '      - run: npm test --if-present');
  }
  const hasPython = languages.has('python') || Boolean(recon.entrypoints?.pythonMains?.length ||
    recon.entrypoints?.pythonTests?.length || recon.entrypoints?.pytestConfig?.length);
  const usesPytest = Boolean(recon.entrypoints?.pythonTests?.length || recon.entrypoints?.pytestConfig?.length ||
    (hasPython && recon.tooling?.hasPytest));
  if (hasPython) {
    steps.push('      - uses: actions/setup-python@v5', '        with:', "          python-version: '3.x'");
    if (usesPytest) {
      for (const requirements of ['requirements.txt', 'requirements-dev.txt']) {
        if (recon.manifests?.includes(requirements)) steps.push('      - run: pip install -r ' + requirements);
      }
      steps.push('      - run: pip install pytest', '      - run: pytest -q');
    } else {
      steps.push('      - run: python -m unittest discover');
    }
  }
  if (languages.has('rust')) {
    steps.push('      - run: rustup update stable', '      - run: cargo +stable test --all-targets');
  }
  if (languages.has('go')) {
    steps.push('      - uses: actions/setup-go@v5', '        with:', "          go-version: 'stable'",
      '      - run: go test ./...');
  }
  if (languages.has('shell') || languages.has('bash') || languages.has('sh')) {
    steps.push('      - shell: bash', '        run: |',
      '          git ls-files -z -- "*.sh" | while IFS= read -r -d "" script; do bash -n -- "$script" || exit 1; done');
  }

  return [
    'name: Compatibility', 'on: [push, pull_request]', 'jobs:', '  test:', '    strategy:',
    '      fail-fast: false', '      matrix:', '        os: [ubuntu-latest, macos-latest, windows-latest]',
    '    runs-on: ${{ matrix.os }}', '    steps:', '      - uses: actions/checkout@v4', ...steps, '',
  ].join('\n');
}

export function buildReportData({
  recon, claims = [], findings = [], fuzz = [], fuzzHttp = [], configTorture = [], lifecycle = [], mutation = null,
  sandbox = null, preflight = null,
  mode = 'standard', targetOs = allOs, testedInCi, extraSkipped = [], generatedAt = new Date().toISOString(),
}) {
  const fuzzRuns = Array.isArray(fuzz) ? fuzz : [fuzz].filter(Boolean);
  const httpRuns = Array.isArray(fuzzHttp) ? fuzzHttp : [fuzzHttp].filter(Boolean);
  const configRuns = Array.isArray(configTorture) ? configTorture : [configTorture].filter(Boolean);
  const lifecycleRuns = Array.isArray(lifecycle) ? lifecycle : [lifecycle].filter(Boolean);
  const claimList = Array.isArray(claims) ? claims : claims?.claims ?? [];
  const allFindings = [
    ...findings, ...(claims?.findings ?? []), ...fuzzRuns.flatMap((item) => item.findings ?? []),
    ...runFindings(httpRuns), ...runFindings(mutation ? [mutation] : []),
    ...configRuns.flatMap((item) => item.findings ?? []),
    ...lifecycleRuns.flatMap((item) => item.findings ?? []),
    ...(sandbox?.findings ?? []),
  ];
  const combined = deduplicateFindings([...allFindings, ...(preflight?.findings ?? [])]);
  return {
    generatedAt, mode, targetOs, recon, claims: claimList, findings: combined, fuzz: fuzzRuns, fuzzHttp: httpRuns,
    configTorture: configRuns, lifecycle: lifecycleRuns, mutation, sandbox, preflight,
    ...computeVerdict(combined, recon, { targetOs, testedInCi, fuzz: fuzzRuns, fuzzHttp: httpRuns, configTorture: configRuns,
      lifecycle: lifecycleRuns, mutation, sandbox, extraSkipped }),
    ciMatrixYaml: recon.ci?.has3OsMatrix ? null : generateCiMatrixYaml(recon),
  };
}

function markdownValue(value) {
  const string = typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? '');
  return string.replace(/[\r\n]+/g, ' ').replace(/[&<>]/g, (char) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[char])).replace(/[\\`*_[\]|]/g, '\\$&');
}

export function renderMarkdownReport(reportData) {
  const { verdict, score, counts, osMatrix, claims, sandbox, fuzz, fuzzHttp = [], configTorture = [], lifecycle = [], findings,
    ciMatrixYaml, coverage, preflight, mutation = null } = reportData;
  const list = values => values.length ? values.map(markdownValue).join('、') : '无';
  const preflightStatus = preflight == null ? '未运行' : !preflight.ok ? '未通过' :
    preflight.checks?.some(check => !check.passed) ? '通过（有警告）' : '通过';
  const lines = [
    '# badtest 检查报告', '',
    '生成时间 ' + markdownValue(reportData.generatedAt) + ' · 模式 ' + markdownValue(reportData.mode), '',
    '## 结论与评分', '', '**' + verdict + '** · ' + score + '/100', '',
    ['P0', 'P1', 'P2', 'P3'].map((k) => k + ' ' + counts[k]).join(' · '), '',
    '## 验证覆盖度', '',
    '- 覆盖级别 · ' + coverage.level,
    '- 功能实测平台（真机/容器/CI） · ' + list(coverage.nativeTestedOs),
    '- 仅语法检查平台 · ' + list(coverage.syntaxOnlyOs ?? []),
    '- 仅静态/模拟平台 · ' + list(coverage.staticOrSimulatedOs),
    '- 已运行入口 · ' + list(coverage.executedEntrypoints),
    '- 未覆盖关键入口' + (coverage.uncoveredEntrypoints.length ? '' : ' · 无'),
    ...coverage.uncoveredEntrypoints.map(({ entry, reason }) => '  - ' + markdownValue(entry) + ' · ' + markdownValue(reason)),
    '- Preflight 预检 · ' + preflightStatus, '',
    '## 三系统兼容性', '',
    '| 系统 | 本机 | 容器 | CI 已验证 | CI 已配置 | 阻塞 | P0 | P1 | P2/P3 | 状态 |',
    '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const [target, row] of Object.entries(osMatrix)) {
    const tested = [row.testedLocally, row.testedInContainer, row.testedInCi, row.configuredInCi].map((value) => value ? '是' : '否');
    lines.push('| ' + [target, ...tested, row.blockers, row.criticals, row.majors, row.minors, row.status].join(' | ') + ' |');
  }
  lines.push('', '## 功能声明', '', '共 ' + claims.length + ' 条。');
  for (const claim of claims.slice(0, 60)) {
    const label = claim.type && claim.value
      ? `[${claim.type}] ${claim.value}${claim.file ? ` (${claim.file}${claim.line ? ':' + claim.line : ''})` : ''}`
      : (claim.claim ?? claim.text ?? claim.name ?? claim.feature ?? claim);
    lines.push('- ' + markdownValue(label) + (claim.status ? ' · ' + markdownValue(claim.status) : ''));
  }
  if (claims.length > 60) lines.push('- … 其余 ' + (claims.length - 60) + ' 条见 badtest-report.json');
  lines.push('', '## 沙箱与动态测试', '');
  lines.push(sandbox
    ? '- 沙箱检查 ' + sandbox.checks.filter((check) => check.passed).length + '/' + sandbox.checks.length + ' 项通过。'
    : '- 沙箱未运行。');
  if (sandbox?.container) {
    const container = sandbox.container;
    lines.push(container.executed
      ? '- 容器检查 ' + container.checks.filter((check) => check.passed).length + '/' + container.checks.length + ' 项通过。'
      : '- 容器 ' + markdownValue(container.reason));
  }
  if (sandbox?.hostileEnv) {
    const { hostilePath, readonlySource, localeTz = [], caseSensitive } = sandbox.hostileEnv;
    const status = item => !item ? '未启用' : item.passed ? '通过' : item.executed ? '未通过' : '未运行';
    const detail = item => status(item) + (item?.reason ? '（' + markdownValue(item.reason) + '）' : '');
    const profiles = localeTz.map(item => markdownValue(item.profile) + ' ' + (item.passed ? '通过' : '未通过'));
    lines.push('- 恶劣环境 · 毒路径 ' + (hostilePath ? '已启用' : '未启用') + ' · 只读源码 ' +
      detail(readonlySource) + ' · 区域与时区 ' + (profiles.join('、') || '未启用') +
      ' · 大小写敏感 ' + detail(caseSensitive));
  }
  if (!fuzz.length && !fuzzHttp.length && !configTorture.length && !lifecycle.length && !mutation) {
    lines.push('- 动态测试未运行。');
  }
  for (const item of fuzz) lines.push('- ' + markdownValue(item.target) + ' · ' + item.passed + '/' + item.casesRun + ' 项通过。');
  for (const item of fuzzHttp) {
    const blocker = item.findings?.find(finding => finding.status === 'CAPABILITY_BLOCKER');
    const reason = item.reason || blocker?.evidence || blocker?.title;
    const status = item.blocker ? ' · 阻塞 ' + markdownValue(reason || '未完成 HTTP 检查') :
      item.skipped && reason ? ' · 跳过 ' + markdownValue(reason) : '';
    lines.push('- HTTP 测试 ' + markdownValue(item.target) + ' · ' + item.passed + '/' + item.casesRun + ' 项通过' + status + '。');
  }
  for (const item of configTorture) {
    lines.push('- 配置测试 ' + markdownValue(item.target) + ' · ' + item.passed + '/' + item.casesRun + ' 项通过。');
    const levels = { 'per-instance': '逐实例核对', 'modified-only': '仅文件变化', 'integrity-only': '仅 JSON 完整性' };
    for (const check of item.configIntegrity ?? []) {
      const level = levels[check.verificationLevel];
      if (level) lines.push('  - ' + markdownValue(check.file) + ' · ' + level);
    }
  }
  for (const item of lifecycle) {
    lines.push('- 生命周期测试 ' + markdownValue(item.target) + ' · ' + item.passed + '/' + item.casesRun + ' 轮通过。');
    const rounds = item.rounds ?? [];
    if (item.crashRecovery?.executed) {
      const { recovered, staleLocksBeforeRestart = [] } = item.crashRecovery;
      lines.push('  - 崩溃恢复 · ' + (recovered ? '通过' : '未通过') + ' · 重启前残留锁 ' + list(staleLocksBeforeRestart));
    } else if (item.crashRecovery) {
      lines.push('  - 崩溃恢复 · 未运行' + (item.crashRecovery.reason ? ' · ' + markdownValue(item.crashRecovery.reason) : ''));
    }
    const lockRounds = rounds.filter(round => Array.isArray(round.staleLocks));
    if (lockRounds.length) lines.push('  - 末轮残留锁 · ' + list(lockRounds.at(-1).staleLocks));
    const diskRounds = rounds.filter(round => Number.isFinite(round.diskBytes));
    if (diskRounds.length) {
      const first = diskRounds[0].diskBytes;
      const last = diskRounds.at(-1).diskBytes;
      lines.push('  - 磁盘用量 · ' + first + ' → ' + last + ' 字节（变化 ' + (last - first) + ' 字节）');
    }
    for (const round of rounds) {
      const status = round.timedOut ? '超时' : round.spawnError || round.signal || '退出码 ' + round.code;
      lines.push('  - 第 ' + round.round + ' 轮 · ' + markdownValue(status) + ' · ' + round.durationMs + ' ms');
    }
  }
  if (mutation) {
    const outcome = mutation.reason ? markdownValue(mutation.reason) : mutation.score == null ? '无可用变异' :
      mutation.killed + '/' + mutation.total + ' 个变异被捕获 · 变异分 ' + mutation.score + '%';
    lines.push('- 变异测试 · ' + outcome);
  }
  for (const item of [...fuzz, ...configTorture, ...lifecycle]) {
    for (const capture of item.forensics ?? []) {
      const detail = capture.artifactPath ?? (capture.processTree ? '已采集进程快照' : '未取得进程快照');
      lines.push('- 超时诊断 ' + markdownValue(item.target) + ' · PID ' + markdownValue(capture.pid) +
        ' · ' + markdownValue(detail));
    }
  }

  lines.push('', '## 发现', '');
  if (!findings.length) lines.push('无发现。');
  for (const severity of severities) {
    const group = findings.filter((item) => normalizeSeverity(item.severity) === severity);
    if (!group.length) continue;
    lines.push('### ' + severity, '');
    for (const finding of group) {
      const location = [finding.file, finding.line].filter((item) => item != null).join(':');
      lines.push('- **' + markdownValue(finding.id) + '** ' +
        [finding.ruleId, finding.title, finding.status, finding.confidence, finding.os?.join(', '), location].filter(Boolean).map(markdownValue).join(' · '));
      for (const [label, value] of [['证据', finding.evidence], ['复现', finding.repro], ['根因', finding.rootCause], ['修复建议', finding.recommendation]]) {
        if (value) lines.push('  - ' + label + ' · ' + markdownValue(value));
      }
    }
    lines.push('');
  }
  if (ciMatrixYaml) lines.push('', '## 建议的三系统 CI', '', '```yaml', ciMatrixYaml.trimEnd(), '```');
  return lines.join('\n').trimEnd() + '\n';
}

export function writeReports(reportData, outDir) {
  outDir = outDir ? path.resolve(outDir) : fs.mkdtempSync(path.join(os.tmpdir(), 'badtest-report-'));
  fs.mkdirSync(outDir, { recursive: true });
  const jsonPath = path.join(outDir, 'badtest-report.json');
  const mdPath = path.join(outDir, 'badtest-report.md');
  fs.writeFileSync(jsonPath, JSON.stringify(reportData, null, 2) + '\n');
  fs.writeFileSync(mdPath, renderMarkdownReport(reportData));
  return { outDir, jsonPath, mdPath };
}
