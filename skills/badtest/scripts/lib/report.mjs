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

export function deduplicateFindings(findings) {
  const unique = new Map();
  for (const raw of findings) {
    const finding = { ...raw, severity: normalizeSeverity(raw.severity) };
    const { ruleId, file, line, evidence } = finding;
    const key = JSON.stringify([ruleId, file, line, String(evidence ?? '').slice(0, 80),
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

export function computeVerdict(findings, recon, opts = {}) {
  const counts = { P0: 0, P1: 0, P2: 0, P3: 0, byCategory: Object.create(null) };
  for (const raw of findings) {
    const key = sevKey(raw.severity);
    counts[key]++;
    const category = raw.category ?? 'OTHER';
    counts.byCategory[category] = (counts.byCategory[category] ?? 0) + 1;
  }
  const { P0, P1, P2, P3 } = counts;
  const score = Math.max(0, Math.min(100, 100 - P0 * 25 - P1 * 10 - P2 * 3 - P3));
  const localOs = opts.sandbox?.hostOs ??
    ({ darwin: 'macos', win32: 'windows', linux: 'linux' }[recon.host?.platform ?? process.platform] || 'linux');
  const testedLocally = Boolean(opts.sandbox?.checks?.length || opts.fuzz?.some((item) => item.casesRun)) &&
    !opts.sandbox?.checks?.some((check) => !check.passed);
  const osMatrix = Object.fromEntries((opts.targetOs ?? allOs).map((target) => {
    const applicable = findings.filter(({ os }) => !os?.length || os.includes(target));
    const matrix = {
      testedLocally: target === localOs && testedLocally,
      testedInContainer: target === 'linux' && Boolean(opts.sandbox?.container?.checks?.some((item) => item.passed)),
      testedInCi: Boolean(opts.testedInCi?.includes(target)),
      configuredInCi: Boolean((recon.ci?.configuredOs ?? recon.ci?.testedOs)?.includes(target)),
      blockers: applicable.filter(({ status }) => status === 'CAPABILITY_BLOCKER').length,
      criticals: applicable.filter(({ severity }) => sevKey(severity) === 'P0').length,
      majors: applicable.filter(({ severity }) => sevKey(severity) === 'P1').length,
      minors: applicable.filter(({ severity }) => ['P2', 'P3'].includes(sevKey(severity))).length,
    };
    matrix.status = statuses.slice(0, 3).find((status) => applicable.some((item) => item.status === status)) ??
      (matrix.testedLocally || matrix.testedInContainer || matrix.testedInCi ? 'VERIFIED_PASS' : 'UNVERIFIED_NEEDS_OS');
    return [target, matrix];
  }));

  let verdict = 'GO (CLEAN)';
  if (findings.some(({ severity, status, confidence: certainty }) =>
    sevKey(severity) === 'P0' && (status === 'VERIFIED_FAIL' || certainty === 'HIGH'))) {
    verdict = 'NO-GO (BLOCKED)';
  } else if (P1) {
    verdict = 'CONDITIONAL GO (RISKY)';
  } else if (P2 || P3 || Object.values(osMatrix).some(({ status }) => status === 'UNVERIFIED_NEEDS_OS')) {
    verdict = 'GO (WITH WARNINGS)';
  }
  return { counts, score, osMatrix, verdict };
}

export function generateCiMatrixYaml(recon) {
  const languages = new Set((recon.languages ?? []).map((language) => language.toLowerCase()));
  const steps = [];
  if (['javascript', 'typescript', 'node', 'node.js', 'js', 'ts'].some((language) => languages.has(language))) {
    steps.push('      - uses: actions/setup-node@v4', '        with:', '          node-version: 22',
      '      - run: npm install', '      - run: npm test --if-present');
  }
  if (languages.has('python')) {
    steps.push('      - uses: actions/setup-python@v5', '        with:', "          python-version: '3.x'",
      '      - run: python -m unittest discover');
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
  recon, claims = [], findings = [], fuzz = [], sandbox = null,
  mode = 'standard', targetOs = allOs, generatedAt = new Date().toISOString(),
}) {
  const fuzzRuns = Array.isArray(fuzz) ? fuzz : [fuzz].filter(Boolean);
  const claimList = Array.isArray(claims) ? claims : claims?.claims ?? [];
  const combined = deduplicateFindings([
    ...findings, ...(claims?.findings ?? []), ...fuzzRuns.flatMap((item) => item.findings ?? []),
    ...(sandbox?.findings ?? []),
  ]);
  return {
    generatedAt, mode, targetOs, recon, claims: claimList, findings: combined, fuzz: fuzzRuns, sandbox,
    ...computeVerdict(combined, recon, { targetOs, fuzz: fuzzRuns, sandbox }),
    ciMatrixYaml: recon.ci?.has3OsMatrix ? null : generateCiMatrixYaml(recon),
  };
}

function markdownValue(value) {
  const string = typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? '');
  return string.replace(/[\r\n]+/g, ' ').replace(/[&<>]/g, (char) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[char])).replace(/[\\`*_[\]|]/g, '\\$&');
}

export function renderMarkdownReport(reportData) {
  const { verdict, score, counts, osMatrix, claims, sandbox, fuzz, findings, ciMatrixYaml } = reportData;
  const lines = [
    '# badtest 检查报告', '',
    '生成时间 ' + markdownValue(reportData.generatedAt) + ' · 模式 ' + markdownValue(reportData.mode), '',
    '## 结论与评分', '', '**' + verdict + '** · ' + score + '/100', '',
    ['P0', 'P1', 'P2', 'P3'].map((k) => k + ' ' + counts[k]).join(' · '), '',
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
  if (!fuzz.length) lines.push('- 动态测试未运行。');
  for (const item of fuzz) lines.push('- ' + markdownValue(item.target) + ' · ' + item.passed + '/' + item.casesRun + ' 项通过。');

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
