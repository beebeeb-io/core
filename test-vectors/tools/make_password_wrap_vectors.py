#!/usr/bin/env python3
"""Generate test-vectors/password_wrap.json: the password copy of the master key (core's
password_wrap module).

An independent implementation of the format, not a port of the Rust: the Argon2id run is the
reference C library (argon2-cffi), HKDF and AES-GCM are `cryptography`.

    stretch  = Argon2id v19 (password bytes, salt, m = 256 MiB, t = 4, p = 2, 32 bytes out,
                             associated data = "beebeeb/password-wrap/v1/stretch")
    wrap_key = HKDF-SHA256 (ikm = stretch, no salt, info = "beebeeb/password-wrap/v1/key", 32 bytes)
    sealed   = AES-256-GCM (wrap_key, nonce, master key,
                            aad = "beebeeb/password-wrap/v1" || u32 BE len || account id (UTF-8) || header)
    header   = version (1) || salt (32)
    blob     = header (33) || nonce (12) || ciphertext (32) || tag (16)          = 93 bytes

The salts, nonces and master keys are fixed public test bytes; a real blob takes salt and nonce from
the OS random source. Rows are added HERE, never in the JSON: the drift guard fails on a hand edit.

    python3 test-vectors/tools/make_password_wrap_vectors.py test-vectors/password_wrap.json
    python3 test-vectors/tools/make_password_wrap_vectors.py --check test-vectors/password_wrap.json
    python3 test-vectors/tools/make_password_wrap_vectors.py --self-test test-vectors/password_wrap.json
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

STRETCH_LABEL = b"beebeeb/password-wrap/v1/stretch"
KEY_INFO = b"beebeeb/password-wrap/v1/key"
AAD_DOMAIN = b"beebeeb/password-wrap/v1"
MEMORY_KIB = 256 * 1024
ITERATIONS = 4
LANES = 2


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


def row(name, password, account_id, master, salt, nonce):
    pw = password.encode("utf-8")
    stretch = argon2id(pw, salt, STRETCH_LABEL)
    wrap_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KEY_INFO).derive(stretch)
    header = bytes([1]) + salt
    id_bytes = account_id.encode("utf-8")
    aad = AAD_DOMAIN + struct.pack(">I", len(id_bytes)) + id_bytes + header
    sealed = AESGCM(wrap_key).encrypt(nonce, master, aad)
    blob = header + nonce + sealed
    assert len(blob) == 93
    return {
        "name": name,
        "password": password,
        "account_id": account_id,
        "master_key": master.hex(),
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "stretch": stretch.hex(),
        "plain_stretch": argon2id(pw, salt, b"").hex(),
        "blob": blob.hex(),
    }


def document():
    return {
        "format": "beebeeb/password-wrap/v1",
        "generator": "test-vectors/tools/make_password_wrap_vectors.py",
        "argon2id": {"version": 19, "memory_kib": MEMORY_KIB, "iterations": ITERATIONS, "lanes": LANES},
        "wraps": [
            row(
                "ascii password",
                "correct horse battery staple",
                "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01",
                bytes(range(0x20)),
                bytes(range(32)),
                bytes(range(0x40, 0x4C)),
            ),
            row(
                "non-ascii password kept as typed (no normalization)",
                "paṩswörd ☃",
                "7f9e2d14-3a6b-4c8d-8e1f-2b4a6c8d0e12",
                bytes([0xC3]) * 32,
                bytes([0xA5]) * 32,
                bytes([0x5A]) * 12,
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
        print(argv[2] + " is not what make_password_wrap_vectors.py writes", file=sys.stderr)
        return 1
    if len(argv) == 3 and argv[1] == "--self-test":
        expected = rendered()
        with open(argv[2], encoding="utf-8", newline="") as f:
            text = f.read()
        if text != expected:
            print("self-test: the committed file does not match its generator: fix that first", file=sys.stderr)
            return 1
        match = re.search(r'("blob":\s*")([0-9a-f])', text)
        if match is None:
            print('self-test: no "blob" row to edit', file=sys.stderr)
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
                print("self-test: --check accepted an edited blob: the check cannot go red", file=sys.stderr)
                return 1
        print("self-test: an edited blob is rejected, the committed file is accepted")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
