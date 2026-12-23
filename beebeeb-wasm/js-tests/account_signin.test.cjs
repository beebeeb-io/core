'use strict';
// The account sign-in surface a web client sees: WasmSignIn and
// WasmApproval driven against each other through a small fake relay. The /oauth requests are
// forms; only the first 4 of 12 typed characters reach a request; a wrong typed code denies
// itself; the master key crosses only as a WasmAccountKey.
const assert = require('node:assert/strict');
const nodeTest = require('node:test');
const wasm = require(process.env.BB_WASM_PKG);

const PHRASE_TEST = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const ACCOUNT_ID = '0f3c2a9e-6b1d-4c8e-9a7f-2d5e8b1c4a60';
const PAGE = 'http://localhost:5176';
const REDIRECT = 'http://127.0.0.1:53111/signin';

function formFields(req) {
  assert.equal(req.contentType, 'application/x-www-form-urlencoded');
  assert.equal(req.body, undefined);
  return Object.fromEntries(new URLSearchParams(req.form));
}

// The server, in memory. No key proof check here (core's own tests verify it); everything else as the server.
class Relay {
  constructor() {
    this.reqs = [];
    this.seen = [];
    this.productOff = false;
  }
  device(req) {
    const f = formFields(req);
    this.seen.push(req.form);
    if (req.path === '/oauth/device_authorization') {
      const n = this.reqs.length;
      this.reqs.push({ id: 'req-' + n, deviceCode: 'dc-' + n, userCode: ['K7QM', 'W4TD'][n], ...f, state: 'pending' });
      const answer = { device_code: 'dc-' + n, user_code: ['K7QM', 'W4TD'][n], verification_uri: PAGE + '/device', expires_in: 600, interval: 2 };
      if (f.redirect_uri) answer.authorization_uri = PAGE + '/authorize?request=' + f.handoff_id;
      return [200, JSON.stringify(answer)];
    }
    assert.equal(req.path, '/oauth/token');
    const r = this.reqs.find((x) => x.deviceCode === f.device_code);
    if (f.pake_message && !r.devicePake) r.devicePake = f.pake_message;
    if (r.state === 'pending' || (r.via === 'redirect' && f.grant_type !== 'authorization_code')) {
      return [400, JSON.stringify({ error: 'authorization_pending', pake_message: r.approverPake })];
    }
    if (r.state === 'denied') return [400, JSON.stringify({ error: 'access_denied', reason: r.reason })];
    if (r.state !== 'approved') return [400, JSON.stringify({ error: 'invalid_grant' })];
    if (f.grant_type === 'authorization_code' && f.code !== r.authCode) return [400, JSON.stringify({ error: 'invalid_grant' })];
    r.state = 'collected';
    return [200, JSON.stringify({
      access_token: 'sess-1', token_type: 'Bearer', expires_in: 3600, scope: 'account:session', session_id: 'sid-1',
      account: { sub: ACCOUNT_ID, email: 'anna@example.test' }, handoff: r.handoff,
    })];
  }
  approver(req) {
    assert.equal(req.needsSession, true);
    assert.equal(req.contentType, 'application/json');
    if (req.body) this.seen.push(JSON.stringify(req.body));
    const tail = req.path.replace('/api/v1/auth/signin-requests/', '');
    if (tail === 'lookup') {
      const r = this.reqs.find((x) => (req.body.user_code ? x.userCode === req.body.user_code : x.handoff_id === req.body.handoff_id));
      if (!r) return [404, '{"error":"not_found"}'];
      return [200, JSON.stringify({
        request_id: r.id, client: { id: r.client_id, label: 'Beebeeb Pass' }, handoff: 'key', handoff_id: r.handoff_id,
        handoff_key: r.handoff_key, device_name: r.device_name, device_kind: 'browser', version: '1.0.0',
        measured: { country: 'NL', same_network: false }, expires_in: 540, redirect: !!r.redirect_uri,
      })];
    }
    const [id, action] = [tail.slice(0, tail.indexOf('/')), tail.slice(tail.indexOf('/') + 1)];
    const r = this.reqs.find((x) => x.id === id);
    if (action === 'pake' && req.method === 'POST') { r.approverPake = req.body.message; return [200, '{}']; }
    if (action === 'pake') return [200, JSON.stringify({ message: r.devicePake ?? null })];
    if (action === 'proof/start') {
      return [200, JSON.stringify({ nonce: Buffer.alloc(32, 1).toString('base64url'), server_public_key: Buffer.alloc(32, 9).toString('base64url') })];
    }
    if (action === 'deny') {
      r.state = 'denied';
      r.reason = req.body.reason;
      const answer = { denied: true };
      if (r.redirect_uri) answer.redirect_to = r.redirect_uri + '?error=access_denied&state=' + r.handoff_id;
      return [200, JSON.stringify(answer)];
    }
    assert.equal(action, 'approve');
    if (this.productOff) {
      r.state = 'denied';
      r.reason = 'product_off';
      return [403, JSON.stringify({ error: 'product_off', redirect_to: r.redirect_uri + '?error=access_denied&state=' + r.handoff_id })];
    }
    assert.equal(req.body.proof.length, 43, 'a 32-byte key proof');
    r.state = 'approved';
    r.via = req.body.via;
    r.handoff = { mode: req.body.via, approver_key: req.body.approver_key, nonce: req.body.nonce, ciphertext: req.body.ciphertext };
    if (r.via === 'redirect') {
      r.authCode = 'ac-' + id;
      return [200, JSON.stringify({ redirect_to: r.redirect_uri + '?code=' + r.authCode + '&state=' + r.handoff_id })];
    }
    return [200, '{}'];
  }
}

function startDevice(relay, redirect, accountOrigin = PAGE) {
  const flow = new wasm.WasmSignIn('pass-extension', ' Firefox on Mac ', 'browser', '1.0.0', redirect, accountOrigin);
  const req = flow.start();
  const fields = formFields(req);
  assert.equal(fields.scope, 'account:session');
  assert.equal(fields.device_name, 'Firefox on Mac');
  const shown = flow.onStarted(...relay.device(req));
  return { flow, shown };
}

function poll(relay, flow) {
  return flow.onToken(...relay.device(flow.poll()));
}

// Run the approver until it waits, is approved or ends; at the review, approve with the key.
function runApprover(relay, approval, req, key) {
  for (;;) {
    const step = approval.onResponse(...relay.approver(req));
    if (step.kind === 'send') req = step.request;
    else if (step.kind === 'review') {
      assert.equal(step.facts.device_name, 'Firefox on Mac');
      assert.equal(step.facts.measured.same_network, false);
      req = approval.approve(key, ACCOUNT_ID);
    } else return step;
  }
}

function assertSignedIn(relay, flow, step) {
  assert.equal(step.kind, 'done');
  assert.equal(step.sessionToken, 'sess-1');
  assert.equal(step.accountId, ACCOUNT_ID);
  assert.equal(step.masterKey, undefined, 'no raw key in the step');
  const key = flow.takeAccountKey();
  assert.ok(key instanceof wasm.WasmAccountKey);
  assert.throws(() => flow.takeAccountKey(), /wrong_state/);
  key.free();
}

nodeTest('scan: the QR alone signs in, and its secret never reaches the relay', () => {
  const relay = new Relay();
  const { flow, shown } = startDevice(relay);
  assert.ok(shown.qrText.startsWith('beebeeb-link:v3:'));
  assert.equal(shown.authorizeUrl, undefined);
  assert.equal(poll(relay, flow).kind, 'waiting');
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const approval = wasm.WasmApproval.fromScan(shown.qrText);
  assert.equal(approval.facts(), undefined);
  assert.deepEqual(runApprover(relay, approval, approval.start(), key), { kind: 'approved' });
  assert.equal(approval.facts().via, 'scan');
  assertSignedIn(relay, flow, poll(relay, flow));
  const qrBody = shown.qrText.slice('beebeeb-link:v3:'.length);
  for (const seen of relay.seen) assert.ok(!seen.includes(qrBody));
  key.free();
});

nodeTest('redirect: approved on the page, collected only with the callback', () => {
  const relay = new Relay();
  const { flow, shown } = startDevice(relay, REDIRECT);
  assert.ok(shown.authorizeUrl.startsWith(PAGE + '/authorize?request='));
  assert.ok(shown.authorizeUrl.endsWith('#' + shown.qrText));
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const approval = wasm.WasmApproval.fromAuthorizeUrl(shown.authorizeUrl);
  const done = runApprover(relay, approval, approval.start(), key);
  assert.equal(done.kind, 'approved');
  assert.equal(poll(relay, flow).kind, 'waiting', 'never by polling');
  assert.throws(() => flow.finishRedirect(done.redirectTo.replace('53111', '9')), /invalid_input/);
  assert.throws(() => flow.finishRedirect(done.redirectTo.replace(/state=[^&]+/, 'state=AAAA')), /invalid_input/);
  const req = flow.finishRedirect(done.redirectTo);
  const fields = formFields(req);
  assert.equal(fields.grant_type, 'authorization_code');
  assert.equal(fields.redirect_uri, REDIRECT);
  assert.throws(() => flow.finishRedirect(done.redirectTo), /invalid_input/, 'a second callback leaves the first alone');
  assertSignedIn(relay, flow, flow.onToken(...relay.device(req)));
  key.free();
});

nodeTest('redirect: only the page the app names is opened', () => {
  assert.throws(() => startDevice(new Relay(), REDIRECT, 'https://account.example.test'), /protocol/);
  assert.throws(() => startDevice(new Relay(), REDIRECT, null), /protocol/, 'none: the public page');
  assert.throws(() => startDevice(new Relay(), REDIRECT, PAGE + '/authorize'), /invalid_input/);
});

nodeTest('the code is typed on the page the app names only', () => {
  assert.equal(startDevice(new Relay()).shown.verificationUri, PAGE + '/device');
  assert.throws(() => startDevice(new Relay(), undefined, 'https://account.example.test'), /protocol/);
  assert.throws(() => startDevice(new Relay(), undefined, null), /protocol/, 'none: the public page');
});

nodeTest('redirect: a refusal goes back to the app, and the server confirms it', () => {
  const relay = new Relay();
  const { flow, shown } = startDevice(relay, REDIRECT);
  const approval = wasm.WasmApproval.fromAuthorizeUrl(shown.authorizeUrl);
  assert.equal(approval.onResponse(...relay.approver(approval.start())).kind, 'review');
  const state = relay.reqs[0].handoff_id;
  const back = REDIRECT + '?error=access_denied&state=' + state;
  assert.equal(formFields(flow.finishRedirect(back)).grant_type, 'urn:ietf:params:oauth:grant-type:device_code');
  assert.equal(poll(relay, flow).kind, 'waiting', 'a callback alone ends nothing');

  const ended = approval.onResponse(...relay.approver(approval.deny('refused')));
  assert.deepEqual(ended, { kind: 'ended', reason: 'denied', redirectTo: back });
  assert.throws(() => flow.finishRedirect(REDIRECT + '?error=access_denied&state=AAAA'), /invalid_input/);
  const req = flow.finishRedirect(ended.redirectTo);
  assert.deepEqual(flow.onToken(...relay.device(req)), { kind: 'ended', reason: 'denied' });
  assert.throws(() => flow.poll(), /wrong_state/);
});

nodeTest('redirect: a product that is off goes back to the app as its own reason', () => {
  const relay = new Relay();
  relay.productOff = true;
  const { flow, shown } = startDevice(relay, REDIRECT);
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const approval = wasm.WasmApproval.fromAuthorizeUrl(shown.authorizeUrl);
  const ended = runApprover(relay, approval, approval.start(), key);
  const back = REDIRECT + '?error=access_denied&state=' + relay.reqs[0].handoff_id;
  assert.deepEqual(ended, { kind: 'ended', reason: 'product_off', redirectTo: back });
  const req = flow.finishRedirect(ended.redirectTo);
  assert.deepEqual(flow.onToken(...relay.device(req)), { kind: 'ended', reason: 'product_off' });
  key.free();
});

nodeTest('approve: the copy of the key goes with cancel() and with the ten minutes', () => {
  const relay = new Relay();
  const { shown } = startDevice(relay);
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const approval = wasm.WasmApproval.fromScan(shown.qrText);
  approval.onResponse(...relay.approver(approval.start()));
  approval.approve(key, ACCOUNT_ID);
  assert.throws(() => approval.deny('refused'), /wrong_state/);
  approval.cancel();
  const request = approval.approve(key, ACCOUNT_ID);
  const now = Date.now;
  Date.now = () => now() + 11 * 60 * 1000;
  try {
    assert.throws(() => approval.onResponse(...relay.approver(request)), /account_key_expired/);
    assert.throws(() => approval.approve(key, ACCOUNT_ID), /account_key_expired/);
  } finally {
    Date.now = now;
  }
  const refusal = approval.deny('refused');
  assert.throws(() => approval.onResponse(503, '{}'), /server/);
  assert.deepEqual(approval.deny('refused'), refusal, 'a refusal that was not stored is sent again');
  assert.deepEqual(approval.onResponse(...relay.approver(refusal)), { kind: 'ended', reason: 'denied' });
  key.free();
});

nodeTest('scan: a refusal on another device sends no browser anywhere', () => {
  const relay = new Relay();
  const { shown } = startDevice(relay, REDIRECT);
  const approval = wasm.WasmApproval.fromScan(shown.qrText);
  approval.onResponse(...relay.approver(approval.start()));
  const ended = approval.onResponse(...relay.approver(approval.deny('refused')));
  assert.deepEqual(ended, { kind: 'ended', reason: 'denied' });
});

nodeTest('typed: 4 characters are sent, the other 8 key SPAKE2', () => {
  const relay = new Relay();
  const { flow, shown } = startDevice(relay);
  assert.match(shown.typedCode, /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const approval = wasm.WasmApproval.fromTyped(shown.typedCode.toLowerCase());
  const lookup = approval.start();
  assert.deepEqual(lookup.body, { user_code: shown.typedCode.slice(0, 4) });
  for (const part of [shown.typedCode.slice(5), shown.typedCode.slice(0, 9)]) {
    assert.throws(() => wasm.WasmApproval.fromTyped(part), /invalid_input/, 'two groups of a code');
  }
  const pake = approval.onResponse(...relay.approver(lookup)).request;
  assert.throws(() => approval.onResponse(503, '{}'), /server/);
  assert.deepEqual(approval.poll(), pake, 'the same message again');
  assert.equal(runApprover(relay, approval, approval.poll(), key).kind, 'wait_for_device');
  assert.throws(() => approval.onResponse(503, '{}'), /server/);
  poll(relay, flow);
  poll(relay, flow);
  assert.equal(runApprover(relay, approval, approval.poll(), key).kind, 'approved');
  assertSignedIn(relay, flow, poll(relay, flow));
  const secret = shown.typedCode.slice(5).replace('-', '');
  for (const seen of relay.seen) assert.ok(!seen.includes(secret));
  key.free();
});

nodeTest('a wrong typed code denies itself; both sides end with wrong_code', () => {
  const relay = new Relay();
  const { flow, shown } = startDevice(relay);
  const last = shown.typedCode.slice(-1);
  const wrong = shown.typedCode.slice(0, -1) + (last === '2' ? '3' : '2');
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const approval = wasm.WasmApproval.fromTyped(wrong);
  assert.equal(runApprover(relay, approval, approval.start(), key).kind, 'wait_for_device');
  poll(relay, flow);
  poll(relay, flow);
  const step = approval.onResponse(...relay.approver(approval.poll()));
  assert.equal(step.kind, 'send');
  assert.ok(step.request.path.endsWith('/deny'));
  assert.deepEqual(step.request.body, { reason: 'wrong_code' });
  assert.deepEqual(approval.onResponse(...relay.approver(step.request)), { kind: 'ended', reason: 'wrong_code' });
  assert.deepEqual(poll(relay, flow), { kind: 'ended', reason: 'wrong_code' });
  key.free();
});

nodeTest('bad input throws core codes', () => {
  assert.throws(() => wasm.WasmApproval.fromTyped('K7QM-234'), /invalid_input/);
  assert.throws(() => wasm.WasmApproval.fromScan('beebeeb-link:v2:AAAA'), /invalid_input/);
  assert.throws(() => wasm.WasmApproval.fromAuthorizeUrl(PAGE + '/authorize?request=AAAA'), /invalid_input/);
  assert.throws(() => new wasm.WasmSignIn('', 'Laptop', 'browser', '1', undefined), /invalid_input/);
  assert.throws(() => wasm.WasmApproval.fromTyped('EFGH-JKLM'), /invalid_input/, 'no Station code');
  const station = wasm.WasmApproval.fromTyped('bcdf gh29');
  assert.deepEqual(station.start().body, { user_code: 'BCDF-GH29' });
  assert.throws(() => station.deny('maybe'), /invalid_input/);
  for (const cls of [wasm.WasmSignIn, wasm.WasmApproval]) {
    for (const name of Object.getOwnPropertyNames(cls.prototype).filter((n) => !n.startsWith('__'))) {
      assert.ok(!/bytes|raw|masterKey|export/i.test(name), name + ' looks like a key getter');
    }
  }
});
