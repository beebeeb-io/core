'use strict';
// The device-link surface a web client sees (crypto review, P2-3 and
// P2-1): the QR path takes the raw scanned text, never fingerprint bytes, and
// carries the device name the approver shows (Guus's ruling of 2026-11-07);
// the typed-code path runs both roles with the approver's confirmation check
// before anything is sealed.
const assert = require('node:assert/strict');
const nodeTest = require('node:test');
const wasm = require(process.env.BB_WASM_PKG);

const MASTER = new Uint8Array(32).fill(7);
const SESSION = new Uint8Array(16).fill(3);
const hex = (bytes) => Buffer.from(bytes).toString('hex');

function otherCode(code) {
  return (code[0] === '2' ? '3' : '2') + code.slice(1);
}

nodeTest('QR path: core parses the scanned text and seals to the scanned key only', () => {
  const link = new wasm.WasmNewDeviceLink(SESSION, '  Web laptop ');
  const fields = link.publicFields();
  assert.equal(fields.device_name, 'Web laptop');
  assert.ok(fields.qr_payload.startsWith('beebeeb-link:v2:'));
  assert.equal(fields.fingerprint, undefined, 'no fingerprint bytes leave core');
  assert.equal(wasm.scannedDeviceLinkName(fields.qr_payload), 'Web laptop', 'the name to show comes from the scan');
  assert.throws(() => wasm.scannedDeviceLinkName(fields.qr_payload.replace('v2:', 'v1:')));

  // A QR text built from anything but a scan is not accepted as bytes.
  assert.throws(() =>
    wasm.sealDeviceLink(MASTER, hex(fields.session_id), fields.public_key, 'Web laptop', link.typedCode()),
  );
  // The right text but a substituted key: refused before sealing.
  assert.throws(() =>
    wasm.sealDeviceLink(MASTER, fields.qr_payload, new Uint8Array(32).fill(9), 'Web laptop', link.typedCode()),
  );
  // The right text and key, but the relay rewrote the name: refused before sealing.
  assert.throws(
    () => wasm.sealDeviceLink(MASTER, fields.qr_payload, fields.public_key, 'Attacker phone', link.typedCode()),
    (error) => error.message === 'device_name_changed',
  );

  const sealed = wasm.sealDeviceLink(MASTER, fields.qr_payload, fields.public_key, 'Web laptop', link.typedCode());
  const material = link.open(sealed.approver_public, sealed.nonce, sealed.ciphertext);
  assert.ok(material);
  assert.throws(() => link.typedCode(), /consumed/);
});

nodeTest('typed-code path: approver first, confirmation before sealing, one attempt each', () => {
  const link = new wasm.WasmNewDeviceLink(SESSION, 'Web laptop');
  const code = link.typedCode();
  const approval = new wasm.WasmTypedApproval(code, SESSION, 'Web laptop');
  assert.equal(approval.deviceName, 'Web laptop');
  assert.throws(() => approval.seal(MASTER), /not confirmed/, 'nothing is sealed before confirm');

  const fresh = new wasm.WasmTypedApproval(code, SESSION, 'Web laptop');
  const receiver = link.answerTypedCode(fresh.message);
  assert.equal(receiver.message.length, 82);
  fresh.confirm(receiver.message);
  const sealed = fresh.seal(MASTER);
  assert.equal(sealed.ciphertext.length, 80);
  assert.ok(receiver.open(sealed.nonce, sealed.ciphertext));
  assert.throws(() => receiver.open(sealed.nonce, sealed.ciphertext), /already been used/);
});

nodeTest('typed-code path: a wrong code or a rewritten name fails at the approver', () => {
  for (const [approverCode, relayedName] of [
    [null, 'Attacker phone'],
    ['wrong', 'Web laptop'],
  ]) {
    const link = new wasm.WasmNewDeviceLink(SESSION, 'Web laptop');
    const code = approverCode === 'wrong' ? otherCode(link.typedCode()) : link.typedCode();
    const approval = new wasm.WasmTypedApproval(code, SESSION, relayedName);
    const receiver = link.answerTypedCode(approval.message);
    assert.throws(() => approval.confirm(receiver.message), (error) => error.message === 'confirmation_failed');
    assert.throws(() => approval.seal(MASTER), /not confirmed/);
  }
});

nodeTest('typed-code path: a non-canonical relayed name and malformed answers are refused', () => {
  assert.throws(() => new wasm.WasmTypedApproval('K7QM-4WTD', SESSION, ' Web laptop'), /malformed_answer/);
  const approval = new wasm.WasmTypedApproval('K7QM-4WTD', SESSION, 'Web laptop');
  assert.throws(() => approval.confirm(new Uint8Array(82)), (error) => error.message === 'malformed_answer');
  const link = new wasm.WasmNewDeviceLink(SESSION, 'Web laptop');
  assert.throws(() => link.answerTypedCode(new Uint8Array(34)), (error) => error.message === 'malformed_answer');
});

// v3 (epic account-signin, I2): one scan carries everything, no typed code; the scan secret
// never leaves in anything sent to the relay; the account key stays an opaque handle.
const PHRASE_TEST = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function b64urlDecode(text) {
  return Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

nodeTest('v3 scan path: scan, seal with the opaque key, open; the secret stays in the QR', () => {
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const link = new wasm.WasmNewDeviceLink(SESSION, 'Pass on Firefox');
  const fields = link.publicFields();
  const qr = link.qrPayloadV3();
  assert.ok(qr.startsWith('beebeeb-link:v3:'));
  const body = b64urlDecode(qr.slice('beebeeb-link:v3:'.length));
  const secret = body.subarray(48, 80);
  assert.equal(JSON.stringify(fields).includes(secret.toString('hex')), false);
  for (const value of [fields.qr_payload, Buffer.from(fields.public_key), fields.device_name]) {
    assert.equal(Buffer.from(value).includes(secret), false, 'no relayed field carries the scan secret');
  }

  const scanned = new wasm.WasmScannedLink(' ' + qr + '\n');
  assert.equal(hex(scanned.handoffId), hex(SESSION));
  assert.equal(scanned.deviceName, 'Pass on Firefox');
  const sealed = scanned.seal(key, fields.public_key, 'Pass on Firefox');
  assert.deepEqual(Object.keys(sealed).sort(), ['approver_key', 'ciphertext', 'nonce']);
  assert.equal(sealed.ciphertext.length, 48);
  for (const value of Object.values(sealed)) {
    assert.equal(Buffer.from(value).includes(secret), false);
  }
  assert.throws(() => scanned.seal(key, fields.public_key, 'Pass on Firefox'), /already been used/);

  const opened = link.openScanned(sealed.approver_key, sealed.nonce, sealed.ciphertext);
  assert.ok(opened instanceof wasm.WasmAccountKey);
  assert.ok(opened.msLeft() > 590000 && opened.msLeft() <= 600000);
  // Same key on both ends: both answer the same approval proof.
  const nonce = new Uint8Array(32).fill(1);
  const server = new Uint8Array(32).fill(9);
  server[0] = 0x42;
  const proofArgs = [nonce, server, new Uint8Array([1, 2, 3]), new TextEncoder().encode('acct')];
  assert.equal(hex(opened.answerApprovalKeyProof(...proofArgs)), hex(key.answerApprovalKeyProof(...proofArgs)));
  assert.notEqual(
    hex(key.answerApprovalKeyProof(...proofArgs)),
    hex(key.answerSessionKeyProof(...proofArgs)),
    'the purpose is bound',
  );
  assert.throws(() => link.qrPayloadV3(), /consumed/);
  key.free();
  opened.free();
});

nodeTest('v3 scan path: another name, a swapped key, another secret or handoff id fail', () => {
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const link = new wasm.WasmNewDeviceLink(SESSION, 'Pass on Firefox');
  const fields = link.publicFields();
  const qr = link.qrPayloadV3();
  assert.throws(
    () => new wasm.WasmScannedLink(qr).seal(key, fields.public_key, 'Attacker phone'),
    (error) => error.message === 'device_name_changed',
  );
  assert.throws(
    () => new wasm.WasmScannedLink(qr).seal(key, new Uint8Array(32).fill(9), 'Pass on Firefox'),
    (error) => error.message === 'device_key_changed',
  );
  // Another handoff id with the device's real key and secret: sealed, but the device refuses it.
  const body = b64urlDecode(qr.slice('beebeeb-link:v3:'.length));
  body[0] ^= 1;
  const edited = 'beebeeb-link:v3:' + body.toString('base64url');
  const sealed = new wasm.WasmScannedLink(edited).seal(key, fields.public_key, 'Pass on Firefox');
  assert.throws(() => link.openScanned(sealed.approver_key, sealed.nonce, sealed.ciphertext), /did not authenticate/);
  for (const refused of [qr.replace('v3:', 'v2:'), fields.qr_payload, 'beebeeb-link:v3:', '']) {
    assert.throws(() => new wasm.WasmScannedLink(refused), (error) => error.message === 'not_a_device_link_qr');
  }
  key.free();
});

nodeTest('v3 scan path: an edited scan secret does not open', () => {
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const link = new wasm.WasmNewDeviceLink(SESSION, 'Pass on Firefox');
  const fields = link.publicFields();
  const body = b64urlDecode(link.qrPayloadV3().slice('beebeeb-link:v3:'.length));
  body[48] ^= 1;
  const sealed = new wasm.WasmScannedLink('beebeeb-link:v3:' + body.toString('base64url')).seal(
    key,
    fields.public_key,
    'Pass on Firefox',
  );
  assert.throws(() => link.openScanned(sealed.approver_key, sealed.nonce, sealed.ciphertext), /did not authenticate/);
  key.free();
});

nodeTest('the opaque account key: typed seal without raw bytes, wrong inputs throw stable codes', () => {
  const key = wasm.WasmAccountKey.fromPhrase(PHRASE_TEST);
  const link = new wasm.WasmNewDeviceLink(SESSION, 'Web laptop');
  const approval = new wasm.WasmTypedApproval(link.typedCode(), SESSION, 'Web laptop');
  const receiver = link.answerTypedCode(approval.message);
  approval.confirm(receiver.message);
  const sealed = approval.sealWithAccountKey(key);
  assert.equal(sealed.ciphertext.length, 80);
  assert.ok(receiver.open(sealed.nonce, sealed.ciphertext));
  assert.throws(() => wasm.WasmAccountKey.fromPhrase('not twelve words'), (error) => error.message === 'invalid_phrase');
  assert.throws(
    () => wasm.WasmAccountKey.fromPasswordCopy(new Uint8Array(10), 'pw', 'acct'),
    (error) => error.message === 'password_copy_did_not_open',
  );
  assert.throws(
    () => wasm.WasmAccountKey.fromPasskey(new Uint8Array(32), new Uint8Array(60)),
    (error) => error.message === 'passkey_did_not_open',
  );
  const props = Object.getOwnPropertyNames(wasm.WasmAccountKey.prototype);
  for (const name of props.filter((n) => !n.startsWith('__'))) {
    assert.ok(!/bytes|raw|export|masterKey/i.test(name), name + ' looks like a byte getter');
  }
  key.free();
});
