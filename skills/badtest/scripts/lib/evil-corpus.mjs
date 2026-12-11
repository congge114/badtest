import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function createEvilFiles(dir, mode = 'standard') {
  const fixtureDir = path.join(dir, 'evil-files');
  fs.mkdirSync(fixtureDir);
  const { stdin } = getEvilCorpus(mode);
  const contents = {
    'empty.bin': '',
    'deep-nested.json': '['.repeat(500) + '0' + ']'.repeat(500),
    'invalid-utf8.txt': Buffer.from([0xff, 0xfe, 0x80, 0xc0, 0xaf, 0x0a]),
    'bom-crlf.json': '\uFEFF{"ok":true}\r\n',
    'proto-pollution.json': stdin.find(item => item.name === 'proto-json').data,
  };
  const files = Object.entries(contents).map(([name, data]) => {
    const file = path.join(fixtureDir, name);
    fs.writeFileSync(file, data, { flag: 'wx' });
    return { name, path: file };
  });
  if (process.platform !== 'win32') {
    const name = 'escape-link';
    const file = path.join(fixtureDir, name);
    fs.symlinkSync(path.join(os.tmpdir(), 'badtest-nonexistent-escape-target'), file);
    files.push({ name, path: file });
  }
  return files;
}

export function getEvilCorpus(mode = 'standard') {
  const argv = Object.entries({
    empty: '',
    spaces: '   ',
    'unknown-flag': '--badtest-nonexistent-flag-xyz',
    separator: '--',
    'short-option': '-Z',
    'leading-dash-name': '-badtest-file',
    traversal: '../../nonexistent-badtest-probe',
    'shell-meta': '$(echo badtest-literal); `echo ok`',
    quotes: 'space "double" and \'single\'',
    unicode: '测试-👨‍👩‍👧‍👦',
    rtl: 'safe\u202Etxt',
    nfd: 'cafe\u0301',
    'reserved-device': 'CON',
    'reserved-file': 'NUL.txt',
    long: 'a'.repeat(mode === 'nuclear' ? 4096 : 300),
    zero: '0',
    'negative-zero': '-0',
    negative: '-1',
    nan: 'NaN',
    infinity: 'Infinity',
    'unsafe-integer': '9007199254740993',
  }).map(([name, value]) => ({ name, value }));
  argv[2].expectNonZero = true;

  const stdin = [
    { name: 'empty', data: '' },
    { name: 'whitespace', data: ' \n\t' },
    { name: 'truncated-json', data: '{"name":' },
    { name: 'proto-json', data: '{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}' },
    { name: 'binary', data: Buffer.from([0x00, 0xff, 0xfe, 0x80]) },
    { name: 'bom-crlf', data: '\uFEFFfirst\r\nsecond\r\n' },
    { name: 'csv-formula', data: '=1+1,normal\n' },
    { name: 'yaml-scalars', data: 'NO: on\n' },
  ];
  if (mode === 'nuclear') {
    stdin.push(
      { name: 'nested-json', data: '['.repeat(500) + '0' + ']'.repeat(500) },
      { name: 'long-line', data: 'a'.repeat(2 * 1024 * 1024) },
    );
  }

  return { argv, stdin, pathNames: ['space dir', '中文目录', 'emoji-test-🧪', 'cafe\u0301'] };
}
