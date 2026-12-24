#!/usr/bin/env python3
"""Generate test-vectors/device_keys.json: the master key sealed for one device (core's device_seal
module) and the app PIN record (core's app_pin module).

An independent implementation of both formats, not a port of the Rust: the Argon2id run is the
reference C library (argon2-cffi), HKDF and AES-GCM are `cryptography`.

    seal_key = HKDF-SHA256 (ikm = device secret, no salt, info = "beebeeb/device-seal/v1/key", 32 bytes)
    sealed   = version (1) || nonce (12) || AES-256-GCM (seal_key, nonce, master key,
               aad = "beebeeb/device-seal/v1" || version || u32 BE len || account id (UTF-8))  = 61 bytes

    record   = version (1) || salt (32) || Argon2id v19 (PIN digits, salt, m = 64 MiB, t = 3, p = 1,
               32 bytes out, associated data = "beebeeb/app-pin/v1")                           = 65 bytes

The keys, secrets, salts and nonces are fixed public test bytes; real ones come from the OS random
source. Rows are added HERE, never in the JSON: the drift guard fails on a hand edit.

    python3 test-vectors/tools/make_device_keys_vectors.py test-vectors/device_keys.json
    python3 test-vectors/tools/make_device_keys_vectors.py --check test-vectors/device_keys.json
    python3 test-vectors/tools/make_device_keys_vectors.py --self-test test-vectors/device_keys.json
"""
import json
import re
import struct
import sys
import tempfile

from argon2.low_level import ARGON2_VERSION, Type, core, error_to_str, ffi, lib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEAL_KEY_INFO = b"beebeeb/device-seal/v1/key"
SEAL_AAD_DOMAIN = b"beebeeb/device-seal/v1"
PIN_LABEL = b"beebeeb/app-pin/v1"
MEMORY_KIB = 64 * 1024
ITERATIONS = 3
LANES = 1


def argon2id(password, salt, associated_data):
    out = ffi.new("uint8_t[]", 32)
    pwd = ffi.new("uint8_t[]", password)
    salt_c = ffi.new("uint8_t[]", salt)
    ad = ffi.new("uint8_t[]", associated_data) if associated_data else ffi.NULL
    ctx = ffi.new(
        "argon2_context *",
        {
            "out": out,
            "outlen": 32,
            "pwd": pwd,
            "pwdlen": len(password),
            "salt": salt_c,
            "saltlen": len(salt),
            "secret": ffi.NULL,
            "secretlen": 0,
            "ad": ad,
            "adlen": len(associated_data),
            "t_cost": ITERATIONS,
            "m_cost": MEMORY_KIB,
            "lanes": LANES,
            "threads": LANES,
            "version": ARGON2_VERSION,
            "allocate_cbk": ffi.NULL,
            "free_cbk": ffi.NULL,
            "flags": lib.ARGON2_DEFAULT_FLAGS,
        },
    )
    status = core(ctx, Type.ID.value)
    if status != lib.ARGON2_OK:
        sys.exit("argon2id failed: " + error_to_str(status))
    return bytes(ffi.buffer(out, 32))


def seal_row(name, master, device_secret, account_id, nonce):
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=SEAL_KEY_INFO).derive(device_secret)
    id_bytes = account_id.encode("utf-8")
    aad = SEAL_AAD_DOMAIN + bytes([1]) + struct.pack(">I", len(id_bytes)) + id_bytes
    sealed = bytes([1]) + nonce + AESGCM(key).encrypt(nonce, master, aad)
    assert len(sealed) == 61
    return {
        "name": name,
        "master_key": master.hex(),
        "device_secret": device_secret.hex(),
        "account_id": account_id,
        "nonce": nonce.hex(),
        "sealed": sealed.hex(),
    }


def pin_row(pin, salt):
    record = bytes([1]) + salt + argon2id(pin.encode("ascii"), salt, PIN_LABEL)
    assert len(record) == 65
    return {"pin": pin, "salt": salt.hex(), "record": record.hex()}


def document():
    return {
        "generator": "test-vectors/tools/make_device_keys_vectors.py",
        "device_seals": [
            seal_row(
                "a user id",
                bytes(range(0x20)),
                bytes(range(0x80, 0xA0)),
                "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01",
                bytes(range(0x40, 0x4C)),
            ),
            seal_row(
                "another account, secret and nonce",
                bytes([0xC3]) * 32,
                bytes([0xA5]) * 32,
                "7f9e2d14-3a6b-4c8d-8e1f-2b4a6c8d0e12",
                bytes([0x5A]) * 12,
            ),
        ],
        "app_pins": [
            pin_row("0420", bytes(range(32))),
            pin_row("123456789012", bytes([0xA5]) * 32),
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
        print(argv[2] + " is not what make_device_keys_vectors.py writes", file=sys.stderr)
        return 1
    if len(argv) == 3 and argv[1] == "--self-test":
        expected = rendered()
        with open(argv[2], encoding="utf-8", newline="") as f:
            text = f.read()
        if text != expected:
            print("self-test: the committed file does not match its generator: fix that first", file=sys.stderr)
            return 1
        match = re.search(r'("sealed":\s*")([0-9a-f])', text)
        if match is None:
            print('self-test: no "sealed" row to edit', file=sys.stderr)
            return 1
        digit = "%x" % ((int(match.group(2), 16) + 1) % 16)
        edited = text[: match.start(2)] + digit + text[match.end(2) :]
        if edited == text:
            print("self-test: the edit changed nothing", file=sys.stderr)
            return 1
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", suffix=".json") as copy:
            copy.write(edited)
            copy.flush()
            if check(copy.name, expected):
                print("self-test: --check accepted an edited row: the check cannot go red", file=sys.stderr)
                return 1
        print("self-test: an edited row is rejected, the committed file is accepted")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
