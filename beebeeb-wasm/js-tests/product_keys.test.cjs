'use strict';
// The keys a page gives to a product's own wasm module. The known answers were computed outside Rust (HKDF-SHA256 over 32
// bytes of 7); beebeeb-core has the same ones for the product key.
const assert = require('node:assert/strict');
const test = require('node:test');
const wasm = require(process.env.BB_WASM_PKG);

const master = () => new Uint8Array(32).fill(7);
const hex = (bytes) => Buffer.from(bytes).toString('hex');

test('both keys are the ones the apps have', () => {
  assert.equal(
    hex(wasm.deriveProductKey(master(), 'example')),
    '5c885840fc2ef86fc02fbfac96d20b0097388281211210e052b619e4be58b46e',
  );
  assert.equal(
    hex(wasm.deriveRecordsKey(master(), 'example')),
    'b4950429dfeb6267f3fb78a1609ebe6d195e491b9d0e83c96add22329f8b8ba3',
  );
});

test('the master key of the page is left alone', () => {
  const key = master();
  wasm.deriveProductKey(key, 'example');
  wasm.deriveRecordsKey(key, 'example');
  assert.deepEqual(key, master());
});

test('a key or a slug that cannot be one is bad_input', () => {
  for (const derive of [wasm.deriveProductKey, wasm.deriveRecordsKey]) {
    for (const [key, slug] of [
      [new Uint8Array(31), 'example'],
      [new Uint8Array(33), 'example'],
      [master(), ''],
      [master(), '2fa'],
      [master(), 'a/b'],
      [master(), 'Example'],
    ]) {
      assert.throws(() => derive(key, slug), (e) => e instanceof Error && e.message === 'bad_input');
    }
  }
});
