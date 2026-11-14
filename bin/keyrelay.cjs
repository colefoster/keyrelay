#!/usr/bin/env node
'use strict';
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
// Fixed locations, not PATH: whoever sets PATH for this command must not choose the interpreter that receives the secret.
const fixed = ['/usr/bin/python3', '/opt/homebrew/bin/python3', '/usr/local/bin/python3'];
const candidates = process.platform === 'win32'
  ? [['py', '-3'], ['python3'], ['python']]
  : fixed.filter(file => fs.existsSync(file)).map(file => [file]);
// -I ignores PYTHON* variables and the user site directory; -S skips site-packages. Loader variables are dropped.
const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(DYLD_|LD_)/.test(name)));
const python = candidates.find(([program, ...args]) => {
  const result = spawnSync(program, [...args, '-I', '-S', '-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'], { stdio: 'ignore', env });
  return result.status === 0;
});
if (!python) {
  const where = process.platform === 'win32' ? '' : ` at ${fixed.join(', ')}`;
  console.error(`Keyrelay needs Python 3.9 or newer${where}. Install it from https://www.python.org/downloads/, then run this command again.`);
  process.exit(1);
}
const [program, ...prefix] = python;
const args = process.argv.slice(2);
const child = spawn(program, [...prefix, '-I', '-S', path.join(__dirname, '..', 'keyrelay.py'), ...(args.length ? args : ['--help'])], { stdio: 'inherit', env });
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => child.kill(signal));
}
child.on('error', error => {
  console.error(`Could not start Keyrelay: ${error.message}`);
  process.exitCode = 1;
});
child.on('exit', (code, signal) => {
  process.exitCode = code ?? (signal in os.constants.signals ? 128 + os.constants.signals[signal] : 1);
});
