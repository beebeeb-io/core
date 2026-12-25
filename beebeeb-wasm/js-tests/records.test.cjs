'use strict';
// The conversions of the records binding: what a row must look like, the shape of a request and of an error. The rules
// themselves are tested in beebeeb-records.
const assert = require('node:assert/strict');
const test = require('node:test');
const wasm = require(process.env.BB_WASM_PKG);

const ACCOUNT = '0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01';
const master = () => new Uint8Array(32).fill(7);
const none = new Uint8Array(0);
const code = (expected) => (e) => e instanceof Error && e.message === expected;
const run = (merge = () => null) => new wasm.RecordsRun(ACCOUNT, 'example', wasm.recordsNewId(), master(), merge);

test('a run starts with a step and gives it again until it is answered', () => {
  const r = run();
  const step = r.next();
  assert.deepEqual(step, { kind: 'store', ids: null });
  assert.deepEqual(r.next(), step);
  assert.throws(() => r.stored(), code('wrong_order'));
  r.free();
});

test('a key, a slug or a device id that cannot be one is bad_input', () => {
  const make = (product, device, key) => () => new wasm.RecordsRun(ACCOUNT, product, device, key, () => null);
  assert.throws(make('example', wasm.recordsNewId(), new Uint8Array(31)), code('bad_input'));
  assert.throws(make('', wasm.recordsNewId(), master()), code('bad_input'));
  assert.throws(make('example', 'phone', master()), code('bad_input'));
});

test('only null is a delete: a missing body, a string or an upper-case id is refused', () => {
  const id = wasm.recordsNewId();
  assert.equal(wasm.recordsRowWaiting({ id, body: null, sync: none }), true);
  assert.equal(wasm.recordsRowWaiting({ id, body: new Uint8Array([1]), sync: none }), true);
  for (const row of [
    { id, sync: none },
    { id, body: 'text', sync: none },
    { id, body: null },
    { id: id.replace(/^.{8}/, 'ABCDEF01'), body: null, sync: none },
    undefined,
  ]) {
    assert.throws(() => wasm.recordsRowWaiting(row), code('bad_input'));
  }
  assert.throws(() => wasm.recordsStartOver({}), code('bad_input'));
});

test('starting over keeps every body and gives no state', () => {
  const id = wasm.recordsNewId();
  const out = wasm.recordsStartOver([{ id, body: new Uint8Array([1, 2]), sync: none }]);
  assert.equal(out.state, null);
  for (const row of out.put) {
    assert.equal(row.id, id);
    assert.deepEqual([...row.body], [1, 2]);
    assert.ok(row.sync instanceof Uint8Array);
  }
  assert.deepEqual(out.remove, []);
  assert.deepEqual(out.gone, []);
});

test('the first commit gives a state, and then the run asks the account', () => {
  const r = run();
  const id = wasm.recordsNewId();
  const out = r.commit(null, [{ id, body: new Uint8Array([1]), sync: none }]);
  assert.ok(Array.isArray(out.put) && Array.isArray(out.remove) && Array.isArray(out.gone));
  r.stored();
  const step = r.next();
  assert.equal(step.kind, 'send');
  assert.equal(step.request.needsSession, true);
  assert.equal('confirmToken' in step.request, false);
  assert.ok(step.request.path.startsWith('/api/v1/'));
  assert.ok(step.request.body === undefined || typeof step.request.body === 'string');
  r.free();
});

test('an account that was never read to the end is not emptied', () => {
  assert.throws(() => wasm.recordsWipeRequest('example', null, true, 'a-token'), code('bad_state'));
});

test('a revision that a number cannot hold exactly is refused', () => {
  assert.equal(typeof wasm.recordsBehind(null, 1), 'boolean');
  for (const wrong of [NaN, -1, 1.5, 2 ** 53, Infinity]) {
    assert.throws(() => wasm.recordsBehind(null, wrong), code('bad_input'));
  }
});
