import fs from 'node:fs';
import path from 'node:path';
import { isRuleSuppressed } from './fs-walk.mjs';
import { isTestOrDocPath, makeFinding, parseInlineIgnores, readJsonSafe, safeReadText } from './utils.mjs';

const pluginKeys = new Set(['name', 'description', 'logo', 'suggestedPrompts', 'displayName',
  'version', 'author', 'homepage', 'repository', 'disabled']);
const claudePluginKeys = new Set(['name', 'version', 'description', 'author', 'homepage', 'repository',
  'license', 'keywords', 'commands', 'agents', 'skills', 'hooks', 'mcpServers', 'outputStyles', 'lspServers']);
const sourceExts = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.py', '.rs', '.go',
  '.sh', '.bash', '.rb', '.php', '.java', '.cs', '.c', '.cpp']);
const commandTarget = /(?:^|[;&|]\s*)(?:node|python3?|bash|sh|tsx|ts-node|ruby|deno\s+run|bun(?:\s+run)?)\s+(?:--?[\w-]+\s+)*["']?((?:\.{1,2}\/)?[\w./-]+\.(?:[cm]?[jt]sx?|py|sh|bash|rb))(?=["'\s;&|]|$)/g;
const stubError = new RegExp('\\bNot' + 'ImplementedError\\b');
const stubMessage = new RegExp('\\b' + 'Not ' + 'implemented\\b', 'i');
const stubMacro = new RegExp('\\b(?:todo|unimplemented)' + '!\\s*\\(');

function frontmatterValue(frontmatter, key) {
  const lines = frontmatter.split('\n');
  const index = lines.findIndex(line => new RegExp('^' + key + '\\s*:').test(line));
  if (index < 0) return false;
  const value = lines[index].replace(/^[^:]+:\s*/, '').trim();
  if (/^[|>][-+]?(?:\s*#.*)?$/.test(value) || !value || value.startsWith('#')) {
    for (const line of lines.slice(index + 1)) {
      if (!line.trim()) continue;
      if (!/^\s+/.test(line)) return false;
      if (!line.trimStart().startsWith('#')) return true;
    }
    return false;
  }
  return !/^(?:null|~|''|"")(?:\s+#.*)?$/i.test(value);
}

function scanStubs(lines, emit, claim) {
  const tokens = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60|\/(?![/*])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/[\\\r\n])+\/[a-z]*|\/\/.*|\/\*[\s\S]*?(?:\*\/|$)|#.*|[^"'#/\x60]+|./g;
  let block = false;
  for (const [idx, line] of lines.entries()) {
    let code = line;
    if (block) {
      const end = line.indexOf('*/');
      if (end < 0) continue;
      code = line.slice(end + 2);
      block = false;
    }
    code = code.replace(tokens, token => {
      if (token.startsWith('/*') && !token.endsWith('*/')) block = true;
      return token.startsWith('#') || token.startsWith('/') ? ' ' : token;
    });
    const withoutStrings = code.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60/g, ' ');
    if ((/\b(?:throw|raise|panic|fatalError)\b/.test(withoutStrings) &&
        (stubMessage.test(code) || stubError.test(withoutStrings))) || stubMacro.test(withoutStrings)) {
      claim('stub', code.trim(), idx + 1);
      emit('CLAIM_UNIMPLEMENTED_STUB', 'P1-Critical', idx + 1, code.trim(),
        '生产代码存在未实现的分支', '调用会触发未实现错误', '实现该分支或移除对应入口');
    }
  }
}

export function extractClaims(rootDir, recon, walkResult) {
  rootDir = path.resolve(rootDir);
  const claims = [];
  const findings = [];
  for (const file of walkResult.files) {
    if (file.isSymlink) continue;
    const readme = /^readme.*\.md$/i.test(file.name);
    const skill = file.name === 'SKILL.md';
    const manifest = file.name === 'package.json' || file.name === 'plugin.json';
    const production = sourceExts.has(file.ext) && !isTestOrDocPath(file.relPosix);
    if (!readme && !skill && !manifest && !production) continue;
    const input = safeReadText(file.absPath);
    if ((!input.ok || input.isBinary) && !manifest) continue;
    const lines = input.text.split(/\r\n|\n|\r/);
    const claim = (type, value, line = null) => claims.push({ type, value, file: file.relPosix, line });
    const emit = (ruleId, severity, line, evidence, title, rootCause, recommendation) => {
      const ignored = parseInlineIgnores(lines[line - 1], lines[line - 2]);
      if (ignored.has(ruleId) || ignored.has('*') ||
          isRuleSuppressed(walkResult.ignoreCfg, ruleId, file.relPosix)) return;
      findings.push(makeFinding({ ruleId, severity, category: ruleId.startsWith('PLUGIN_') || ruleId === 'MANIFEST_INVALID_JSON' ? 'PACKAGING' :
        ruleId === 'CLAIM_UNIMPLEMENTED_STUB' ? 'FEATURE_GAP' : 'BUG',
      file: file.relPosix, line, evidence, title, rootCause, recommendation,
      isTestOrDoc: isTestOrDocPath(file.relPosix) }));
    };
    const missingEntry = (target, line, base = path.dirname(file.absPath)) => {
      if (target.includes('*') || fs.existsSync(path.resolve(base, target))) return;
      emit('CLAIM_MISSING_ENTRY', 'P0-Blocker', line, target,
        '声明的入口文件缺失', '目标路径无法解析', '补齐入口文件或更正路径');
    };
    const extractCommands = (value, line) => {
      for (const match of value.matchAll(commandTarget)) {
        if (readme && fs.existsSync(path.resolve(rootDir, match[1]))) continue;
        missingEntry(match[1], line);
      }
    };

    if (readme || skill) {
      let fence = '';
      let shellFence = false;
      for (const [idx, line] of lines.entries()) {
        const lineNo = idx + 1;
        const marker = /^\s{0,3}(\x60{3,}|~{3,})\s*(\w*)/.exec(line);
        if (marker) {
          if (!fence) {
            fence = marker[1];
            shellFence = /^(?:bash|sh|shell|zsh|console|terminal|cmd|powershell|ps1)?$/i.test(marker[2]);
          } else if (marker[1][0] === fence[0] && marker[1].length >= fence.length && !marker[2]) fence = '';
          continue;
        }
        if (readme && (!fence || shellFence)) for (const match of line.matchAll(/(?:^|[^\w-])(--[a-z][\w-]*)/gi)) {
          claim('flag', match[1], lineNo);
        }
        if (fence) {
          if (readme && shellFence) {
            const command = line.trim().replace(/^\$\s+/, '');
            if (/^[\w.\/-]+(?:\s|$)/.test(command)) claim('command', command, lineNo);
            extractCommands(command, lineNo);
          }
          continue;
        }
        const prose = line.replace(/\x60+[^\x60]*\x60+/g, '');
        const link = /\[[^\]]*\]\(\s*(?:<([^>]+)>|((?:\\.|[^\s()\\]|\([^()]*\))+))|\[[^\]]+\]:\s*(?:<([^>]+)>|(\S+))/g;
        for (const match of prose.matchAll(link)) {
          const target = match.slice(1).find(Boolean);
          if (!target || /^(?:[a-z][\w+.-]*:|[#/])/i.test(target)) continue;
          let relative = target.split(/[?#]/)[0].replace(/\\([() ])/g, '$1');
          try {
            relative = decodeURIComponent(relative);
          } catch {
            // 保留无效编码以检查原始路径。
          }
          if (!relative) continue;
          claim('link', target, lineNo);
          if (!fs.existsSync(path.resolve(path.dirname(file.absPath), relative))) {
            const primary = skill || /^readme\.md$/i.test(file.relPosix);
            emit('CLAIM_BROKEN_LINK', primary ? 'P1-Critical' : 'P2-Major', lineNo, target,
              'Markdown 相对链接失效', '链接目标不存在', '更正相对路径或补齐目标');
          }
        }
      }
      if (skill) {
        const frontmatter = /^---[ \t]*\n([\s\S]*?)\n---[ \t]*(?:\n|$)/.exec(lines.join('\n'))?.[1];
        if (!frontmatter || !['name', 'description'].every(key => frontmatterValue(frontmatter, key))) {
          emit('SKILL_BAD_FRONTMATTER', 'P0-Blocker', 1, 'name / description',
            'SKILL.md 元数据无效', 'YAML frontmatter 缺少有效字段', '填写非空 name 和 description');
        }
      }
    }
    if (manifest) {
      const isClaudeManifest = /(?:^|\/)\.claude-plugin\/plugin\.json$/.test(file.relPosix);
      const { ok, data, error } = readJsonSafe(file.absPath, { strict: file.name === 'package.json' || isClaudeManifest, input });
      if (!ok) {
        emit('MANIFEST_INVALID_JSON', 'P0-Blocker', null, error,
          '清单 JSON 无效', '无法解析清单', '修复清单 JSON 语法');
        continue;
      }
      if (data && typeof data === 'object') {
        const propertyLine = key => {
          const index = lines.findIndex(line => line.includes(JSON.stringify(key)));
          return index < 0 ? null : index + 1;
        };
        if (file.name === 'package.json') {
          for (const key of ['bin', 'main', 'exports', 'scripts']) {
            const visit = value => {
              if (typeof value === 'string') {
                const line = propertyLine(key);
                if (key === 'scripts') {
                  claim('script', value, line);
                  extractCommands(value, line);
                } else if (key !== 'exports' || value.startsWith('./')) {
                  claim('entry', value, line);
                  missingEntry(value, line);
                }
              } else if (value && typeof value === 'object') Object.values(value).forEach(visit);
            };
            visit(data[key]);
          }
        } else {
          const allowedKeys = isClaudeManifest ? claudePluginKeys : pluginKeys;
          for (const key of Object.keys(data)) if (!allowedKeys.has(key)) {
            emit('PLUGIN_UNKNOWN_FIELD', 'P1-Critical', propertyLine(key), key,
              'plugin.json 包含未知字段', '字段未在插件契约中定义', '移除未知字段或使用受支持字段');
          }
          const pluginRoot = isClaudeManifest ? path.dirname(path.dirname(file.absPath)) : path.dirname(file.absPath);
          if (Object.hasOwn(data, 'logo') && (typeof data.logo !== 'string' ||
              /^(?:[a-z][\w+.-]*:|[\\/])/i.test(data.logo) ||
              !/\.(?:svg|png|jpe?g|webp)$/i.test(data.logo) ||
              !fs.existsSync(path.resolve(pluginRoot, data.logo)))) {
            emit('PLUGIN_BAD_LOGO', 'P2-Major', propertyLine('logo'), String(data.logo),
              '插件 logo 无效', 'logo 路径或文件格式无效（仅支持 png/svg/jpg/jpeg/webp 相对路径）', '使用存在的相对图片路径');
          }
          if (Array.isArray(data.suggestedPrompts) && data.suggestedPrompts.length > 3) {
            emit('PLUGIN_TOO_MANY_PROMPTS', 'P3-Minor', propertyLine('suggestedPrompts'),
              String(data.suggestedPrompts.length), '插件建议提示词过多', '建议提示词超过三个', '最多保留三条建议');
          }
          if (!isClaudeManifest && fs.existsSync(path.join(pluginRoot, 'hooks', 'hooks.json')) &&
              !fs.existsSync(path.join(pluginRoot, 'hooks.json'))) {
            emit('PLUGIN_MISPLACED_HOOKS', 'P1-Critical', null, 'hooks/hooks.json',
              '插件 hooks 文件位置错误', '原生插件根目录缺少 hooks.json', '将 hooks.json 放在插件根目录');
          }
        }
      }
    }
    if (production) scanStubs(lines, emit, claim);
  }
  return { claims, findings };
}
