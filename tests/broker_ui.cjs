// Runs the broker page's inline submit script (read from stdin) against a mocked DOM.
// Usage: node tests/broker_ui.cjs < script.js  (invoked by tests/test_ui.py)
'use strict';
const assert = require('assert');
const fs = require('fs');
const vm = require('vm');

const SCRIPT = fs.readFileSync(0, 'utf8');
const FAKE = 'demo-value';
const flush = () => new Promise(resolve => setImmediate(resolve));

function setup(names = null, expiresIn = 300) {
  const page = {fetches: [], timers: new Map(), nextTimer: 1, listener: null, active: null, clock: 1e12, intervals: new Map()};
  const focusable = el => Object.assign(el, {focus() { page.active = el; }});
  const button = {disabled: false, textContent: 'Send once'};
  const inputs = (names || ['secret']).map(name => focusable({value: '', disabled: false, dataset: {name}}));
  const input = inputs[0];
  const reveal = {disabled: false, pressed: 'false', setAttribute(_, value) { this.pressed = value; },
    getAttribute() { return this.pressed; }, addEventListener(_, fn) { this.click = fn; }};
  const classes = new Set();
  const message = focusable({textContent: '', classList: {
    toggle(name, on) { on ? classes.add(name) : classes.delete(name); },
    contains: name => classes.has(name),
  }});
  const form = {
    removed: false,
    dataset: names ? {bundle: '1', expiresIn: String(expiresIn)} : {expiresIn: String(expiresIn)},
    addEventListener(type, fn) { assert.strictEqual(type, 'submit'); page.listener = fn; },
    querySelector(selector) { assert.strictEqual(selector, 'button'); return button; },
    querySelectorAll() { return inputs; },
    remove() { this.removed = true; },
  };
  const h1 = {textContent: 'Ready for a secret'};
  const intro = {textContent: 'Review the command before supplying the secret. The request expires after five minutes.'};
  const countdown = {textContent: ''};
  const elements = {form, message, intro, reveal, countdown};
  const document = {
    title: 'Ready for a secret · Keyrelay',
    getElementById: id => elements[id] || null,
    querySelector(selector) { assert.strictEqual(selector, 'h1'); return h1; },
  };
  const fetch = (url, options) => new Promise((resolve, reject) => {
    const call = {url, options, resolve, reject};
    if (options.signal) options.signal.addEventListener('abort', () => {
      const error = new Error('The operation was aborted');
      error.name = 'AbortError';
      reject(error);
    });
    page.fetches.push(call);
  });
  const context = vm.createContext({
    document, fetch, AbortController,
    location: {pathname: '/r/fake-request'},
    setTimeout(fn, ms) { const id = page.nextTimer++; page.timers.set(id, {fn, ms}); return id; },
    clearTimeout(id) { page.timers.delete(id); },
    setInterval(fn, ms) { const id = page.nextTimer++; page.intervals.set(id, {fn, ms}); return id; },
    clearInterval(id) { page.intervals.delete(id); },
    Date: {now: () => page.clock},
  });
  vm.runInContext(SCRIPT, context);
  assert.ok(page.listener, 'submit listener registered');
  const submit = () => page.listener({preventDefault() {}});
  const advance = seconds => { page.clock += seconds * 1000; page.intervals.forEach(({fn}) => fn()); };
  return {page, button, input, inputs, message, form, h1, intro, document, submit, reveal, countdown, advance};
}

function response(status) {
  return {ok: status >= 200 && status < 300, status};
}

function assertSending(ui) {
  assert.strictEqual(ui.input.value, '');
  assert.strictEqual(ui.input.type, 'password');
  assert.strictEqual(ui.reveal.disabled, true);
  assert.strictEqual(ui.input.disabled, true);
  assert.strictEqual(ui.button.disabled, true);
  assert.strictEqual(ui.button.textContent, 'Sending…');
  assert.strictEqual(ui.message.textContent, 'Sending…');
}

function assertSucceeded(ui) {
  assert.strictEqual(ui.form.removed, true);
  assert.strictEqual(ui.h1.textContent, 'Secret sent');
  assert.match(ui.intro.textContent, /accepted the secret/);
  assert.doesNotMatch(ui.intro.textContent, /before supplying/);
  assert.strictEqual(ui.document.title, 'Secret sent · Keyrelay');
  assert.match(ui.message.textContent, /^Sent\./);
  assert.strictEqual(ui.message.classList.contains('error'), false);
  assert.strictEqual(ui.page.active, ui.message);
  assert.strictEqual(ui.page.timers.size, 0, 'timeout cleared');
  assert.strictEqual(ui.page.intervals.size, 0, 'countdown stopped');
}

function assertExpired(ui) {
  assert.strictEqual(ui.h1.textContent, 'This request expired');
  assert.strictEqual(ui.document.title, 'Expired · Keyrelay');
  assert.match(ui.message.textContent, /expired\. Ask your agent for a new link/);
  assert.ok(ui.inputs.every(input => input.disabled && input.value === '' && input.type === 'password'));
  assert.strictEqual(ui.button.disabled, true);
  assert.strictEqual(ui.reveal.disabled, true);
  assert.strictEqual(ui.button.textContent, 'Expired');
  assert.strictEqual(ui.page.intervals.size, 0, 'countdown stopped');
}

function assertRecovered(ui, pattern) {
  assert.match(ui.message.textContent, pattern);
  assert.strictEqual(ui.message.classList.contains('error'), true);
  assert.ok(!ui.message.textContent.includes(FAKE), 'value not shown');
  assert.strictEqual(ui.input.value, '');
  assert.strictEqual(ui.input.disabled, false);
  assert.strictEqual(ui.button.disabled, false);
  assert.strictEqual(ui.button.textContent, 'Send once');
  assert.strictEqual(ui.page.active, ui.input);
  assert.strictEqual(ui.form.removed, false);
  assert.strictEqual(ui.h1.textContent, 'Ready for a secret');
  assert.strictEqual(ui.document.title, 'Ready for a secret · Keyrelay');
  assert.strictEqual(ui.page.timers.size, 0, 'timeout cleared');
}

const scenarios = {
  async multiFieldSendsBundleAndClearsEveryField() {
    const names = ['apiKey', 'apiSecret', 'accessToken', 'accessTokenSecret'];
    const ui = setup(names);
    ui.inputs.forEach(input => { input.value = 'fake-' + input.dataset.name; });
    ui.reveal.click();
    assert.ok(ui.inputs.every(input => input.type === 'text'));
    ui.submit();
    await flush();
    const sent = JSON.parse(JSON.parse(ui.page.fetches[0].options.body).secret);
    assert.deepStrictEqual(sent, Object.fromEntries(names.map(name => [name, 'fake-' + name])));
    assert.ok(ui.inputs.every(input => input.value === '' && input.disabled && input.type === 'password'));
    ui.page.fetches[0].resolve(response(200));
    await flush();
    assertSucceeded(ui);
  },

  async duplicatePendingSubmitThenSuccess() {
    const ui = setup();
    ui.input.value = FAKE;
    ui.submit();
    ui.submit();
    await flush();
    assert.strictEqual(ui.page.fetches.length, 1);
    const [call] = ui.page.fetches;
    assert.strictEqual(call.url, '/r/fake-request/submit');
    assert.strictEqual(call.options.method, 'POST');
    assert.deepStrictEqual(JSON.parse(call.options.body), {secret: FAKE});
    assertSending(ui);
    call.resolve(response(200));
    await flush();
    assertSucceeded(ui);
    assert.strictEqual(ui.page.fetches.length, 1);
  },

  async revealResetsOnFailedSubmission() {
    const ui = setup();
    ui.input.value = FAKE;
    ui.reveal.click();
    assert.strictEqual(ui.input.type, 'text');
    assert.strictEqual(ui.reveal.pressed, 'true');
    ui.reveal.click();
    assert.strictEqual(ui.input.type, 'password');
    ui.reveal.click();
    ui.submit();
    await flush();
    assertSending(ui);
    ui.reveal.click();
    assert.strictEqual(ui.input.type, 'password');
    ui.page.fetches[0].resolve(response(500));
    await flush();
    assert.strictEqual(ui.reveal.disabled, false);
    assert.strictEqual(ui.reveal.pressed, 'false');
    assert.strictEqual(ui.input.value, '');
  },

  async networkFailureIsAmbiguousThenManualRetry() {
    const ui = setup();
    ui.input.value = FAKE;
    ui.submit();
    await flush();
    assertSending(ui);
    ui.page.fetches[0].reject(new TypeError('Failed to fetch ' + FAKE));
    await flush();
    assertRecovered(ui, /Could not confirm delivery[\s\S]*check your terminal/);
    assert.ok(!ui.message.textContent.includes('Failed to fetch'), 'raw diagnostic hidden');
    await flush();
    assert.strictEqual(ui.page.fetches.length, 1, 'no automatic retry');

    ui.input.value = FAKE;
    ui.submit();
    await flush();
    assert.strictEqual(ui.page.fetches.length, 2);
    ui.page.fetches[1].resolve(response(200));
    await flush();
    assertSucceeded(ui);
  },

  async timeoutAbortsAndRecovers() {
    const ui = setup();
    ui.input.value = FAKE;
    ui.submit();
    await flush();
    assert.strictEqual(ui.page.timers.size, 1);
    const [[id, timer]] = ui.page.timers;
    assert.strictEqual(timer.ms, 15000);
    ui.page.timers.delete(id);
    timer.fn();
    await flush();
    assert.strictEqual(ui.page.fetches.length, 1);
    assertRecovered(ui, /Could not confirm delivery/);
  },

  async countdownLocksThePageAtExpiry() {
    const ui = setup(null, 125);
    assert.strictEqual(ui.countdown.textContent, 'Expires in 2:05.');
    ui.advance(65);
    assert.strictEqual(ui.countdown.textContent, 'Expires in 1:00.');
    ui.input.value = FAKE;
    ui.advance(60);
    assertExpired(ui);
    ui.submit();
    await flush();
    assert.strictEqual(ui.page.fetches.length, 0, 'nothing sent after expiry');
  },

  async sleptTabExpiresOnSubmit() {
    // A background tab may skip interval ticks; the submit itself checks the clock.
    const ui = setup(null, 10);
    ui.page.clock += 11000;
    ui.input.value = FAKE;
    ui.submit();
    await flush();
    assert.strictEqual(ui.page.fetches.length, 0);
    assertExpired(ui);
  },

  async brokerExpiryLocksThePage() {
    const ui = setup();
    ui.input.value = FAKE;
    ui.submit();
    await flush();
    ui.page.fetches[0].resolve(response(404));
    await flush();
    assertExpired(ui);
  },

  async httpErrorsAreCategorized() {
    const expected = {
      400: /^Not accepted\. This request may already have a secret/,
      403: /^Access denied\./,
      500: /^Not sent \(error 500\)/,
    };
    for (const [status, pattern] of Object.entries(expected)) {
      const ui = setup();
      ui.input.value = FAKE;
      ui.submit();
      await flush();
      ui.page.fetches[0].resolve(response(Number(status)));
      await flush();
      assertRecovered(ui, pattern);
      assert.strictEqual(ui.page.fetches.length, 1);
    }
  },
};

(async () => {
  for (const [name, run] of Object.entries(scenarios)) {
    try {
      await run();
    } catch (error) {
      console.error(name + ': ' + error.message);
      process.exit(1);
    }
  }
  console.log('ok ' + Object.keys(scenarios).length);
})();
