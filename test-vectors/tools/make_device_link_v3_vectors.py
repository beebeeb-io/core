#!/usr/bin/env python3
"""Generate test-vectors/device_link_v3.json: the v3 device-link QR and scan seal, and the
`Approval` key proof (epic account-signin, I2).

An independent implementation of the format, not a port of the Rust: X25519, HKDF, AES-GCM and
HMAC are `cryptography`, SHA-256 is hashlib, base64url is the standard library.

    qr          = "beebeeb-link:v3:" + base64url_nopad(handoff_id (16) || fingerprint (32)
                                                        || scan_secret (32) || device name (UTF-8))
    fingerprint = SHA-256("beebeeb/device-link/fingerprint/v1" || device public key)
    key         = HKDF-SHA256(ikm = X25519(approver, device) || scan_secret, no salt,
                              info = "beebeeb/device-link/scan-seal/v3/key", 32 bytes)
    ciphertext  = AES-256-GCM(key, nonce, master key (32),
                              aad = "beebeeb/device-link/scan-seal/v3" || handoff_id || device key || approver key)

    approval proof = HMAC-SHA256(HKDF-SHA256(X25519(account, server), info = "beebeeb/key-proof/mac-key/v1"),
                       "beebeeb/key-proof/transcript/v1" || "approval" || lv(request_id) || lv(account_id)
                       || nonce || account public || server public),
    account private = HKDF-SHA256(master key, info = "beebeeb-x25519-identity"), lv = u32 BE length prefix.

Every key, secret and nonce here is a fixed public test value; real ones come from the OS random
source. Rows are added HERE, never in the JSON: the drift guard fails on a hand edit.

    python3 test-vectors/tools/make_device_link_v3_vectors.py test-vectors/device_link_v3.json
    python3 test-vectors/tools/make_device_link_v3_vectors.py --check test-vectors/device_link_v3.json
    python3 test-vectors/tools/make_device_link_v3_vectors.py --self-test test-vectors/device_link_v3.json
"""
import base64
import hashlib
import json
import re
import struct
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

QR_PREFIX = "beebeeb-link:v3:"
FINGERPRINT_DOMAIN = b"beebeeb/device-link/fingerprint/v1"
SCAN_KEY_INFO = b"beebeeb/device-link/scan-seal/v3/key"
SCAN_AAD_DOMAIN = b"beebeeb/device-link/scan-seal/v3"
PROOF_KEY_INFO = b"beebeeb/key-proof/mac-key/v1"
PROOF_TRANSCRIPT_DOMAIN = b"beebeeb/key-proof/transcript/v1"
ACCOUNT_KEY_INFO = b"beebeeb-x25519-identity"


def hkdf(ikm, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


def public_of(private):
    key = x25519.X25519PrivateKey.from_private_bytes(private)
    return key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def exchange(private, public):
    key = x25519.X25519PrivateKey.from_private_bytes(private)
    return key.exchange(x25519.X25519PublicKey.from_public_bytes(public))


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fingerprint(public):
    return hashlib.sha256(FINGERPRINT_DOMAIN + public).digest()


def qr_text(handoff_id, device_public, scan_secret, name_bytes):
    return QR_PREFIX + b64url(handoff_id + fingerprint(device_public) + scan_secret + name_bytes)


def seal(handoff_id, device_public, scan_secret, approver_private, nonce, master):
    approver_public = public_of(approver_private)
    shared = exchange(approver_private, device_public)
    key = hkdf(shared + scan_secret, SCAN_KEY_INFO)
    aad = SCAN_AAD_DOMAIN + handoff_id + device_public + approver_public
    return approver_public, shared, key, aad, AESGCM(key).encrypt(nonce, master, aad)


def flip(data):
    return data[:-1] + bytes([data[-1] ^ 0x01])


def seal_row(name, handoff_id, device_name, device_private, scan_secret, approver_private, nonce, master):
    device_public = public_of(device_private)
    approver_public, shared, key, aad, ciphertext = seal(
        handoff_id, device_public, scan_secret, approver_private, nonce, master
    )
    assert len(ciphertext) == 48
    return {
        "name": name,
        "handoff_id": handoff_id.hex(),
        "device_name": device_name,
        "device_private": device_private.hex(),
        "device_public": device_public.hex(),
        "fingerprint": fingerprint(device_public).hex(),
        "scan_secret": scan_secret.hex(),
        "qr_text": qr_text(handoff_id, device_public, scan_secret, device_name.encode("utf-8")),
        "approver_private": approver_private.hex(),
        "approver_public": approver_public.hex(),
        "shared_secret": shared.hex(),
        "seal_key": key.hex(),
        "aad": aad.hex(),
        "nonce": nonce.hex(),
        "master_key": master.hex(),
        "ciphertext": ciphertext.hex(),
    }


def refused_opens(base):
    """Seals the base row's new device must refuse: each is what an attacker or a mix-up hands it
    under the base row's own handoff id and device key."""
    handoff_id = bytes.fromhex(base["handoff_id"])
    device_public = bytes.fromhex(base["device_public"])
    scan_secret = bytes.fromhex(base["scan_secret"])
    approver_private = bytes.fromhex(base["approver_private"])
    nonce = bytes.fromhex(base["nonce"])
    master = bytes.fromhex(base["master_key"])
    rows = []

    def add(why, approver_public, ciphertext, row_nonce=nonce):
        rows.append({"why": why, "approver_public": approver_public.hex(), "nonce": row_nonce.hex(),
                     "ciphertext": ciphertext.hex()})

    pub, _, _, _, ct = seal(handoff_id, device_public, flip(scan_secret), approver_private, nonce, master)
    add("sealed under another scan secret", pub, ct)
    pub, _, _, _, ct = seal(flip(handoff_id), device_public, scan_secret, approver_private, nonce, master)
    add("sealed for another handoff id", pub, ct)
    attacker_public = public_of(bytes(range(0xA0, 0xC0)))
    pub, _, _, _, ct = seal(handoff_id, attacker_public, scan_secret, approver_private, nonce, master)
    add("sealed to a swapped device key", pub, ct)
    other_approver = public_of(bytes(range(0xC0, 0xE0)))
    add("approver key swapped on the way", other_approver, bytes.fromhex(base["ciphertext"]))
    add("ciphertext edited", bytes.fromhex(base["approver_public"]), flip(bytes.fromhex(base["ciphertext"])))
    add("nonce edited", bytes.fromhex(base["approver_public"]), bytes.fromhex(base["ciphertext"]), flip(nonce))
    # v2 key schedule (shared || 8-character code, v2 info and AAD): a v2 seal never opens as v3.
    shared = exchange(approver_private, device_public)
    v2_key = hkdf(shared + b"K7QM4WTD", b"beebeeb/device-link/qr-seal/v2/key")
    v2_aad = b"beebeeb/device-link/qr-seal/v2" + handoff_id + device_public + public_of(approver_private)
    add("a v2 QR seal", public_of(approver_private), AESGCM(v2_key).encrypt(nonce, master, v2_aad))
    return rows


def refused_qr(base):
    handoff_id = bytes.fromhex(base["handoff_id"])
    device_public = bytes.fromhex(base["device_public"])
    scan_secret = bytes.fromhex(base["scan_secret"])
    name = base["device_name"].encode("utf-8")
    fixed = handoff_id + fingerprint(device_public) + scan_secret
    body = b64url(fixed + name)
    return [
        {"why": "the v2 prefix", "text": "beebeeb-link:v2:" + body},
        {"why": "no prefix", "text": body},
        {"why": "no name", "text": QR_PREFIX + b64url(fixed)},
        {"why": "padding", "text": QR_PREFIX + b64url(fixed + name + b"x") + "=="},
        {"why": "name with a leading space", "text": QR_PREFIX + b64url(fixed + b" " + name)},
        {"why": "name with a zero-width joiner", "text": QR_PREFIX + b64url(fixed + "a\u200db".encode("utf-8"))},
        {"why": "name not UTF-8", "text": QR_PREFIX + b64url(fixed + b"\xff\xfe")},
        {"why": "name over 160 bytes", "text": QR_PREFIX + b64url(fixed + b"n" * 161)},
        {"why": "all-zero scan secret", "text": QR_PREFIX + b64url(handoff_id + fingerprint(device_public)
                                                                   + bytes(32) + name)},
        {"why": "white space inside", "text": QR_PREFIX + body[:10] + " " + body[10:]},
        {"why": "standard base64 alphabet", "text": QR_PREFIX + base64.b64encode(
            bytes([0xFB]) * 15 + fixed[15:] + name).rstrip(b"=").decode("ascii")},
    ]


def lv(data):
    return struct.pack(">I", len(data)) + data


def approval_row(name, master, server_private, nonce, request_id, account_id):
    account_private = hkdf(master, ACCOUNT_KEY_INFO)
    account_public = public_of(account_private)
    server_public = public_of(server_private)
    mac_key = hkdf(exchange(account_private, server_public), PROOF_KEY_INFO)
    mac = hmac.HMAC(mac_key, hashes.SHA256())
    mac.update(PROOF_TRANSCRIPT_DOMAIN + b"approval" + lv(request_id) + lv(account_id) + nonce + account_public
               + server_public)
    return {
        "name": name,
        "master_key": master.hex(),
        "server_private": server_private.hex(),
        "server_public": server_public.hex(),
        "account_public": account_public.hex(),
        "nonce": nonce.hex(),
        "request_id": request_id.hex(),
        "account_id": account_id.hex(),
        "response": mac.finalize().hex(),
    }


def document():
    base = seal_row(
        "ascii name",
        bytes(range(16)),
        "Guus's laptop",
        bytes(range(0x20, 0x40)),
        bytes(range(0x40, 0x60)),
        bytes(range(0x60, 0x80)),
        bytes(range(0x80, 0x8C)),
        bytes([0x42]) * 32,
    )
    return {
        "format": "beebeeb/device-link/scan-seal/v3",
        "generator": "test-vectors/tools/make_device_link_v3_vectors.py",
        "qr_prefix": QR_PREFIX,
        "seals": [
            base,
            seal_row(
                "non-ascii name, four-byte scalars",
                bytes([0xF0]) * 16,
                "Firefox op Guus\u2019 Mac \U0001F4F1",
                bytes([0x5C]) * 32,
                bytes([0xE7]) * 32,
                bytes([0x0D]) * 32,
                bytes([0x99]) * 12,
                bytes(range(0xD0, 0xF0)),
            ),
        ],
        "refused_opens": {"seal": base["name"], "rows": refused_opens(base)},
        "refused_qr": refused_qr(base),
        "approval_key_proofs": [
            approval_row(
                "uuid request id and account id",
                bytes([0x41]) * 32,
                bytes([0x73]) * 32,
                bytes([0x19]) * 32,
                b"2f6c1d0e-8a3b-4c5d-9e7f-0a1b2c3d4e5f",
                b"0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01",
            ),
            approval_row(
                "raw 16-byte request id",
                bytes(range(0x10, 0x30)),
                bytes(range(0x30, 0x50)),
                bytes(range(0x50, 0x70)),
                bytes(range(16)),
                b"7f9e2d14-3a6b-4c8d-8e1f-2b4a6c8d0e12",
            ),
        ],
    }


def rendered():
    return json.dumps(document(), indent=2, ensure_ascii=True) + "\n"


def check(path, expected):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read() == expected


def main(argv):
    if len(argv) == 2 and not argv[1].startswith("-"):
        with open(argv[1], "w", encoding="utf-8", newline="") as f:
            f.write(rendered())
        return 0
    if len(argv) == 3 and argv[1] == "--check":
        if check(argv[2], rendered()):
            print(argv[2] + " matches its generator")
            return 0
        print(argv[2] + " is not what make_device_link_v3_vectors.py writes", file=sys.stderr)
        return 1
    if len(argv) == 3 and argv[1] == "--self-test":
        expected = rendered()
        with open(argv[2], encoding="utf-8", newline="") as f:
            text = f.read()
        if text != expected:
            print("self-test: the committed file does not match its generator: fix that first", file=sys.stderr)
            return 1
        match = re.search(r'("ciphertext":\s*")([0-9a-f])', text)
        if match is None:
            print('self-test: no "ciphertext" row to edit', file=sys.stderr)
            return 1
        digit = "%x" % ((int(match.group(2), 16) + 1) % 16)
        edited = text[: match.start(2)] + digit + text[match.end(2) :]
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", suffix=".json") as copy:
            copy.write(edited)
            copy.flush()
            if check(copy.name, expected):
                print("self-test: --check accepted an edited ciphertext: the check cannot go red", file=sys.stderr)
                return 1
        print("self-test: an edited ciphertext is rejected, the committed file is accepted")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
