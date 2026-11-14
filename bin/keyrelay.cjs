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
// -I ignores PYTHON* variables and the user site directory; -S skips site-packages. On POSIX, Python also gets
// only the variables the command may receive (plus any --pass-env names): /usr/bin/python3 on macOS is an xcrun
// shim that DEVELOPER_DIR and friends can redirect, so those are never passed, even when named.
const args = process.argv.slice(2);
const named = new Set();
for (let i = 0; i < args.length && args[i] !== '--'; i++) {
  if (args[i] === '--pass-env' && i + 1 < args.length) named.add(args[++i]);
  else if (args[i].startsWith('--pass-env=')) named.add(args[i].slice('--pass-env='.length));
}
const base = name => ['PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'TERM', 'TZ'].includes(name) || name.startsWith('LC_');
const never = name => /^(DYLD_|LD_|NODE_|DEVELOPER_DIR$|SDKROOT$|TOOLCHAINS$|xcrun_)/i.test(name);
for (const name of named) {
  if (never(name) && process.env[name] !== undefined) {
    console.error(`Keyrelay's npm launcher never passes ${name}; --pass-env ${name} cannot be honored.`);
    process.exit(1);
  }
}
const env = process.platform === 'win32'
  ? Object.fromEntries(Object.entries(process.env).filter(([name]) => !never(name)))
  : Object.fromEntries(Object.entries(process.env).filter(([name]) => (base(name) || named.has(name)) && !never(name)));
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
