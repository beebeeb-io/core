'use strict';
// Client-version-commitment 01: the key-only version seal and the restore seal.
const assert = require('node:assert/strict');
const test = require('node:test');
const wasm = require(process.env.BB_WASM_PKG);

const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const master = () => bytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
const FILE = 1;
// A thrown JsError, not a TypeError from a missing export.
const notMissing = (e) => !(e instanceof TypeError);
const vid = (n) => new Uint8Array(12).fill(n);

// A protected row: its sealer for further versions, its resolved key and write target.
function protectedRow(idByte, counter) {
  const item = wasm.newOwnerItemId(master());
  const seal = (byte, n, name = 'a.txt') => wasm.encryptNameForNewItemVersion(item, name, null, 2, vid(byte), n);
  const current = seal(idByte, counter);
  const resolved = wasm.resolveOwnedKey(master(), item.idText, FILE, undefined, current);
  return { item, seal, current, key: resolved.key, target: resolved.writeTarget };
}

test('carrying keeps the id and the counter and changes the name', () => {
  const row = protectedRow(0xaa, 4);
  const out = wasm.encryptNameCarryingVersion(row.key, 'b.txt', undefined, row.current);
  assert.notEqual(out, row.current);
  const meta = wasm.decrypt_name_metadata_with_key(row.key, out);
  assert.equal(meta.name, 'b.txt');
  assert.equal(meta.version_id, 'aa'.repeat(12));
  assert.equal(Number(meta.version_counter), 4);
  assert.equal(meta.chunk_format, 2);
});

test('a legacy name stays a plain seal', () => {
  const key = bytes('a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf');
  const legacy = wasm.encrypt_name_for(key, 'old.txt', null, 0);
  const out = wasm.encryptNameCarryingVersion(key, 'new.txt', undefined, legacy);
  const meta = wasm.decrypt_name_metadata_with_key(key, out);
  assert.equal(meta.name, 'new.txt');
  assert.equal(meta.chunk_format, 0);
  assert.ok(meta.version_id == null);
  assert.ok(meta.version_counter == null);
});

test('a name that does not open under the key is refused', () => {
  const row = protectedRow(0xaa, 4);
  assert.throws(() => wasm.encryptNameCarryingVersion(new Uint8Array(32), 'b.txt', undefined, row.current), notMissing);
});

test('restore gives the restored id with the counter one above the highest', () => {
  const row = protectedRow(0xaa, 4);
  const restored = row.seal(0xbb, 2);
  const listed = [row.seal(0xcc, 7), row.seal(0xbb, 2)];
  const out = wasm.encryptNameForRestore(row.target, 'a.txt', undefined, restored, listed);
  const meta = wasm.decrypt_name_metadata_with_key(row.key, out);
  assert.equal(meta.version_id, 'bb'.repeat(12));
  assert.equal(Number(meta.version_counter), 8);
  assert.equal(meta.name, 'a.txt');
});

test('nothing protected gives undefined', () => {
  const name = wasm.encrypt_name_with_chunk_format(master(), '66666666-6666-4666-8666-666666666666', 'a.txt', null, 0);
  const resolved = wasm.resolveOwnedKey(master(), '66666666-6666-4666-8666-666666666666', FILE, undefined, name);
  const out = wasm.encryptNameForRestore(resolved.writeTarget, 'a.txt', undefined, name, [name]);
  assert.equal(out, undefined);
});

test('an unprotected version over a protected row is refused', () => {
  const row = protectedRow(0xaa, 4);
  const plain = wasm.encrypt_name_for(row.key, 'a.txt', null, 0);
  assert.throws(() => wasm.encryptNameForRestore(row.target, 'a.txt', undefined, plain, []), notMissing);
});
