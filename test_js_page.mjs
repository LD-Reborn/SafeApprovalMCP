// test_js_page.mjs — runs the REAL served APP_JS against a live local relay
// with a minimal DOM shim (node 18+; no browser). It proves the pushed-event
// page behavior end to end: form hides after the decision, auth_failed shows
// it again, the result appears INLINE (request card stays visible), and the
// page never issues a single /request/status poll.
// usage: node test_js_page.mjs <base_url> <token> <pw> <appjs_file> <ok|auth|dead>
import { webcrypto } from 'node:crypto'; // node < 19 has no global crypto
if (!globalThis.crypto) // node >= 19: crypto exists but is getter-only
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto });
import fs from 'node:fs';
import vm from 'node:vm';

const [,, BASE, TOK, PW, JSFILE, MODE] = process.argv;
if (!BASE || !TOK || !PW || !JSFILE || !MODE) {
  console.error('usage: node test_js_page.mjs <base> <token> <pw> <appjs> <ok|auth|dead>');
  process.exit(2);
}
const calls = [];

class El {
  constructor(id) {
    this.id = id; this.hidden = INITIAL_HIDDEN.has(id); this._text = '';
    this.className = '';
    this.value = ''; this.checked = false; this.disabled = false;
    this.dataset = {}; this.children = []; this.listeners = {};
  }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); }
  appendChild(c) { this.children.push(c); return c; }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  focus() {} select() {} scrollIntoView() {}
}
// elements that start with the [hidden] attribute in the served PAGE
const INITIAL_HIDDEN = new Set(['req', 'winrow', 'keeprow', 'scopewarn',
  'errbox', 'resbox']);
const els = new Map();
const getEl = (id) => {
  if (!els.has(id)) els.set(id, new El(id));
  return els.get(id);
};
globalThis.document = {
  getElementById: getEl,
  createElement: () => new El(''),
  querySelector: () => getEl('_h1'),
  querySelectorAll: () => [],
  activeElement: null,
  title: '',
};
globalThis.history = { replaceState() {} };
globalThis.location = { hash: '#/r/' + TOK, pathname: '/' };
globalThis.localStorage = {
  m: new Map(),
  getItem(k) { return this.m.has(k) ? this.m.get(k) : null; },
  setItem(k, v) { this.m.set(k, String(v)); },
};
const realFetch = globalThis.fetch;
globalThis.fetch = (path, opts) => {
  calls.push(String(path));
  return realFetch(BASE + path, opts);
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const state = () => ({ reqHidden: getEl('req').hidden,
  formHidden: getEl('form').hidden, errHidden: getEl('errbox').hidden,
  resHidden: getEl('resbox').hidden, status: getEl('status').textContent });
async function until(fn, ms, what) {
  const t0 = Date.now();
  for (;;) {
    if (fn()) return;
    if (Date.now() - t0 > ms) {
      throw new Error(`timeout: ${what} :: ${JSON.stringify(state())}`); }
    await sleep(50);
  }
}
const submit = () => getEl('form').listeners.submit[0]({ preventDefault() {} });

vm.runInThisContext(fs.readFileSync(JSFILE, 'utf8'), { filename: 'app.js' });

try {
  await until(() => getEl('req').hidden === false
    && getEl('cmd').textContent.length > 0, 10000, 'form rendered');
  if (MODE === 'dead') {
    // re-opening a finished request: command+reason stay readable, the
    // decision UI and countdown are gone, outcome shown in the status
    await until(() => getEl('form').hidden === true
      && getEl('status').textContent.length > 0, 10000, 'read-only card');
    const fail = [];
    if (getEl('req').hidden !== false) {
      fail.push('#req (command/reason) must stay visible for finished reqs'); }
    if (!getEl('cmd').textContent.includes('echo hi')) {
      fail.push('command missing: ' + getEl('cmd').textContent); }
    if (getEl('countwrap').hidden !== true) {
      fail.push('countdown should be hidden for finished reqs'); }
    const st = getEl('status').textContent;
    if (!/abgelaufen|abgelehnt/.test(st)) {
      fail.push('status text wrong: ' + st); }
    if (calls.some((c) => c.includes('/request/events'))) {
      fail.push('finished page must not open the event stream'); }
    if (fail.length) {
      console.error('CHECKS FAILED:\n - ' + fail.join('\n - '));
      process.exit(1); }
    console.log(`PAGE-RUNTIME-OK mode=${MODE} status=${st}`);
    process.exit(0);
  }
  getEl('pw').value = PW;
  submit();
  if (MODE === 'auth') {
    // daemon reports auth_failed -> form and error must come back
    await until(() => getEl('form').hidden === false
      && getEl('errbox').hidden === false, 15000, 'auth_failed re-show');
    getEl('pw').value = PW;
    submit();
  }
  await until(() => getEl('form').hidden === true
    && getEl('resbox').hidden === false, 15000, 'inline result after ok');

  const fail = [];
  if (!getEl('status').textContent.includes('Ausgef')) {
    fail.push('status text wrong: ' + getEl('status').textContent); }
  if (!getEl('resout').textContent.includes('JS-PUSH-OUT')) {
    fail.push('inline result missing: ressum='
      + JSON.stringify(getEl('ressum').textContent) + ' resout='
      + JSON.stringify(getEl('resout').textContent.slice(0, 80))); }
  if (getEl('req').hidden !== false) {
    fail.push('#req (command/reason) must stay visible after completion'); }
  if (getEl('countwrap').hidden !== true) {
    fail.push('countdown should be hidden after completion'); }
  const polled = calls.filter((c) => c.includes('/request/status'));
  if (polled.length) { fail.push('page polled status: ' + polled.length + 'x'); }
  if (!calls.some((c) => c.includes('/request/events'))) {
    fail.push('event stream was never opened'); }

  if (fail.length) {
    console.error('CHECKS FAILED:\n - ' + fail.join('\n - '));
    process.exit(1); }
  console.log(`PAGE-RUNTIME-OK mode=${MODE} calls=[${[...new Set(calls)].join(' ')}]`);
  process.exit(0);
} catch (e) {
  console.error('HARNESS FAIL: ' + e.message);
  process.exit(1);
}
