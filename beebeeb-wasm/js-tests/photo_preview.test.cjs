'use strict';
// The sealed photo preview: fixed length, bound to its file and purpose.
const assert = require('node:assert/strict');
const test = require('node:test');
const wasm = require(process.env.BB_WASM_PKG);

const key = () => Uint8Array.from({ length: 32 }, (_, i) => i);
const FILE = '11111111-2222-4333-8444-555555555555';
const OTHER_FILE = '11111111-2222-4333-8444-555555555556';
const BLURHASH = 'LEHV6nWB2yk8pyo0adR*.7kCMdnj';
// The known answer of beebeeb-core/src/photo_preview.rs.
const KNOWN =
  'JCQkJCQkJCQkJCQkfnt1KF05phkgyqsKqtmUEnIG8rpv8l4gmQrd-FkCepZ1grI4NOMhDZdWzNC_ql0Zal2VvvKsgbXO-MnZUmrl0z_S3NnGu6bZ5DfVqadVjj4y';
// A thrown JsError, not a TypeError from a missing export.
const refused = (e) => !(e instanceof TypeError);

test('seals to 124 base64url characters and opens again', () => {
  const sealed = wasm.sealPhotoPreview(key(), FILE, BLURHASH);
  assert.match(sealed, /^[A-Za-z0-9_-]{124}$/);
  assert.equal(wasm.openPhotoPreview(key(), FILE, sealed), BLURHASH);
  assert.equal(wasm.openPhotoPreview(key(), FILE, KNOWN), BLURHASH);
});

test('refuses another file, another key and a text that is not a preview', () => {
  assert.throws(() => wasm.openPhotoPreview(key(), OTHER_FILE, KNOWN), refused);
  assert.throws(() => wasm.openPhotoPreview(new Uint8Array(32), FILE, KNOWN), refused);
  assert.throws(() => wasm.openPhotoPreview(key(), FILE, BLURHASH), refused);
  assert.throws(() => wasm.sealPhotoPreview(key(), FILE, 'not a blurhash'), refused);
});
