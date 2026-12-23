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
    hex(wasm.deriveProductKey(master(), 'twofa')),
    '9a63e98520ce04b6666f74b21488a0df30c5ccd6d047a2acaa508a7525563f54',
  );
  assert.equal(
    hex(wasm.deriveRecordsKey(master(), 'twofa')),
    '7b5a11723aaeb50881c4de688d2221e6539d8677747b71950bfa6ac04a091520',
  );
});

test('the master key of the page is left alone', () => {
  const key = master();
  wasm.deriveProductKey(key, 'twofa');
  wasm.deriveRecordsKey(key, 'twofa');
  assert.deepEqual(key, master());
});

test('a key or a slug that cannot be one is bad_input', () => {
  for (const derive of [wasm.deriveProductKey, wasm.deriveRecordsKey]) {
    for (const [key, slug] of [
      [new Uint8Array(31), 'twofa'],
      [new Uint8Array(33), 'twofa'],
      [master(), ''],
      [master(), '2fa'],
      [master(), 'a/b'],
      [master(), 'Twofa'],
    ]) {
      assert.throws(() => derive(key, slug), (e) => e instanceof Error && e.message === 'bad_input');
    }
  }
});
