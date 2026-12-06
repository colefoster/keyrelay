// Opens a Keyrelay approval link in headless Chromium, types a fake value, sends it, and saves screenshots.
// Usage: node capture.cjs CHROME_BINARY URL OUT_DIR   (Node 22+ for the built-in WebSocket)
'use strict';
const {spawn} = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const [chrome, url, out] = process.argv.slice(2);
const VALUE = 'demo-token-not-real-4821';
const W = 924, H = 584;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function main() {
  fs.mkdirSync(out, {recursive: true});
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'kr-demo-chrome-'));
  const proc = spawn(chrome, ['--headless', '--remote-debugging-port=0', '--user-data-dir=' + profile,
    '--hide-scrollbars', '--no-first-run', '--window-size=' + W + ',' + H, 'about:blank'], {stdio: 'ignore'});
  try {
    let port = null;
    for (let i = 0; i < 100 && !port; i++) {
      await sleep(100);
      try { port = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]; } catch {}
    }
    if (!port) throw new Error('Chromium did not start');
    const target = (await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()).find(t => t.type === 'page');
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
    let id = 0;
    const waiting = new Map();
    ws.onmessage = event => {
      const msg = JSON.parse(event.data);
      if (msg.id && waiting.has(msg.id)) {
        const {resolve, reject} = waiting.get(msg.id);
        waiting.delete(msg.id);
        msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
      }
    };
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      waiting.set(++id, {resolve, reject});
      ws.send(JSON.stringify({id, method, params}));
    });
    let shot = 0;
    const capture = async label => {
      const {data} = await send('Page.captureScreenshot', {format: 'png'});
      const name = String(shot++).padStart(3, '0') + '-' + label + '.png';
      fs.writeFileSync(path.join(out, name), Buffer.from(data, 'base64'));
    };
    await send('Emulation.setDeviceMetricsOverride', {width: W, height: H, deviceScaleFactor: 1, mobile: false});
    await send('Page.enable');
    await send('Page.navigate', {url});
    await sleep(1200);
    await capture('open');
    await send('Runtime.evaluate', {expression: "document.querySelector('input').focus()"});
    for (let i = 0; i < VALUE.length; i++) {
      await send('Input.insertText', {text: VALUE[i]});
      if (i % 3 === 2 || i === VALUE.length - 1) await capture('type');
    }
    await sleep(1000);
    await capture('typed');
    const box = JSON.parse((await send('Runtime.evaluate', {returnByValue: true, expression:
      "JSON.stringify(document.querySelector('button[type=submit]').getBoundingClientRect())"})).result.value);
    const x = box.x + box.width / 2, y = box.y + box.height / 2;
    await send('Input.dispatchMouseEvent', {type: 'mouseMoved', x, y});
    await send('Input.dispatchMouseEvent', {type: 'mousePressed', x, y, button: 'left', clickCount: 1});
    await send('Input.dispatchMouseEvent', {type: 'mouseReleased', x, y, button: 'left', clickCount: 1});
    await sleep(800);
    await capture('sent');
    ws.close();
  } finally {
    proc.kill();
    await sleep(300);
    fs.rmSync(profile, {recursive: true, force: true});
  }
}

main().catch(error => { console.error(error.message); process.exit(1); });
