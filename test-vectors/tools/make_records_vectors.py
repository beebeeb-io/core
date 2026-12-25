#!/usr/bin/env python3
"""Writes test-vectors/records_v1.json: the key, the plaintext and the envelope of an encrypted record.

An implementation of its own, from the text in beebeeb-records/README.md ("Sealing") and with nothing but the Python
standard library, so it shares no code with the Rust crate. HKDF-SHA256 is RFC 5869, ChaCha20-Poly1305 is RFC 8439 and
the extended nonce is draft-irtf-cfrg-xchacha-03; the known answers of the last two are checked before anything is
written.

    make_records_vectors.py FILE               write the file
    make_records_vectors.py --check FILE       the committed file is exactly what this script writes
    make_records_vectors.py --self-test FILE   --check goes red on an edited file
"""

import hashlib
import hmac
import json
import re
import struct
import sys
import tempfile

KEY_INFO = b"beebeeb/records/v1/"
AAD_DOMAIN = b"beebeeb/records/v1"
VERSION = 1
PAD = 256
MAX_BODY = 65100

MASTER_KEY = bytes(range(0x20, 0x40))
OTHER_MASTER_KEY = bytes([7]) * 32
ID = bytes.fromhex("6d0c5a0e4a534a0b9f0b3a1f6d1f7c11")
OTHER_ID = bytes.fromhex("0b7c4b7e31f14f0e8d4a6b6f0f0b1d22")
DEVICE = bytes.fromhex("9a1d3c527f0e4c1b8a552f3f7f0f6e10")


# ---- Primitives ----

def hkdf_sha256(ikm, info, length=32):
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    out, block, n = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([n]), hashlib.sha256).digest()
        out += block
        n += 1
    return out[:length]


def rotl(value, by):
    return ((value << by) | (value >> (32 - by))) & 0xFFFFFFFF


def rounds(state):
    x = list(state)

    def quarter(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return x


CONSTANTS = struct.unpack("<4I", b"expand 32-byte k")


def chacha20_block(key, counter, nonce):
    state = CONSTANTS + struct.unpack("<8I", key) + (counter,) + struct.unpack("<3I", nonce)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(state, rounds(state))))


def chacha20(key, counter, nonce, data):
    out = bytearray()
    for at in range(0, len(data), 64):
        stream = chacha20_block(key, counter + at // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[at:at + 64], stream))
    return bytes(out)


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    total = 0
    for at in range(0, len(message), 16):
        total = (total + int.from_bytes(message[at:at + 16] + b"\x01", "little")) * r % ((1 << 130) - 5)
    return ((total + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def hchacha20(key, nonce):
    x = rounds(CONSTANTS + struct.unpack("<8I", key) + struct.unpack("<4I", nonce))
    return struct.pack("<8I", *(x[:4] + x[12:]))


def xchacha20_poly1305(key, nonce, plain, aad):
    key = hchacha20(key, nonce[:16])
    nonce = bytes(4) + nonce[16:]
    sealed = chacha20(key, 1, nonce, plain)

    def filled(data):
        return data + bytes(-len(data) % 16)

    message = filled(aad) + filled(sealed) + struct.pack("<QQ", len(aad), len(sealed))
    return sealed + poly1305(chacha20_block(key, 0, nonce)[:32], message)


def check_primitives():
    """The known answers of draft-irtf-cfrg-xchacha-03, 2.2.1 and A.3.1, and of RFC 5869, A.3."""
    derived = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
    assert derived.hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
            b"sunscreen would be it.")
    sealed = xchacha20_poly1305(bytes(range(0x80, 0xA0)), bytes(range(0x40, 0x58)), text,
                                bytes.fromhex("50515253c0c1c2c3c4c5c6c7"))
    assert sealed.hex().startswith("bd6d179d3e83d43b9576579493c0e939")
    assert sealed[-16:].hex() == "c0875924c1c7987947deafd8780acf49"
    okm = hkdf_sha256(bytes([0x0B]) * 22, b"", 42)
    assert okm.hex() == ("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                         "9d201395faa4b61a96c8")


# ---- The format ----

def head(major, value):
    """The shortest CBOR head."""
    if value < 24:
        return bytes([major | value])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * width):
            return bytes([major | info]) + value.to_bytes(width, "big")
    raise ValueError(value)


def frame(counter, device, body, below=b"", version=bytes(8)):
    return (b"\xa5" + b"\x61s" + head(0x00, counter) + b"\x61d" + head(0x40, len(device)) + device
            + b"\x61v" + head(0x40, len(version)) + version
            + b"\x61p" + head(0x40, len(below)) + below + b"\x61b" + head(0x40, len(body)) + body)


def padded(data):
    data += b"\x80"
    return data + bytes(-len(data) % PAD)


def records_key(master_key, product):
    return hkdf_sha256(master_key, KEY_INFO + product.encode("ascii"))


def associated_data(product, record_id, version=VERSION):
    return AAD_DOMAIN + b"\x00" + product.encode("ascii") + b"\x00" + record_id + bytes([version])


def envelope(master_key, product, record_id, nonce, plain):
    return (bytes([VERSION]) + nonce
            + xchacha20_poly1305(records_key(master_key, product), nonce, plain, associated_data(product, record_id)))


# ---- The rows ----

def nonce(n):
    return bytes((n * 16 + i) % 256 for i in range(24))


def pattern(n):
    return bytes((i * 7 + 3) % 251 for i in range(n))


def version_name(n):
    """Random in real life; here a name that is the same in every run."""
    return hashlib.sha256(b"version %d" % n).digest()[:8]


def past(n):
    """The names of version 1 to n of a record, the nearest first."""
    return [version_name(i) for i in range(n, 0, -1)]


def record(n, name, counter, body, product="example", record_id=ID, whole=True, below=()):
    version = version_name(100 + n)
    plain = padded(frame(counter, DEVICE, body, b"".join(below), version))
    sealed = envelope(MASTER_KEY, product, record_id, nonce(n), plain)
    row = {
        "name": name,
        "product": product,
        "id": record_id.hex(),
        "counter": str(counter),
        "device": DEVICE.hex(),
        "below": [name.hex() for name in below],
        "version": version.hex(),
        "nonce": nonce(n).hex(),
        "envelope_len": len(sealed),
        "envelope_sha256": hashlib.sha256(sealed).hexdigest(),
    }
    if whole:
        row["body"] = body.hex()
        row["plaintext"] = plain.hex()
        row["aad"] = associated_data(product, record_id).hex()
        row["envelope"] = sealed.hex()
    else:
        assert body == pattern(len(body))
        row["body_pattern_len"] = len(body)
    return row


def refused(name, sealed, says="unreadable", product="example", record_id=ID):
    return {"name": name, "product": product, "id": record_id.hex(), "envelope": sealed.hex(), "says": says}


def refusals():
    body = b"abc"
    good_frame = frame(5, DEVICE, body)
    good = envelope(MASTER_KEY, "example", ID, nonce(1), padded(good_frame))

    def sealed(plain, n=2):
        assert len(plain) % PAD == 0
        return envelope(MASTER_KEY, "example", ID, nonce(n), plain)

    def flipped(at):
        changed = bytearray(good)
        changed[at] ^= 1
        return bytes(changed)

    wide_counter = b"\xa5\x61s\x18\x05" + good_frame[4:]
    other_order = (b"\xa5\x61d\x50" + DEVICE + b"\x61s\x05" + b"\x61v\x48" + bytes(8) + b"\x61p\x40" + b"\x61b\x43" + body)
    no_past = (b"\xa4\x61s\x05" + b"\x61d\x50" + DEVICE + b"\x61v\x48" + bytes(8) + b"\x61b\x43" + body)
    no_name = (b"\xa4\x61s\x05" + b"\x61d\x50" + DEVICE + b"\x61p\x40" + b"\x61b\x43" + body)
    short_name = frame(5, DEVICE, body, version=bytes(7))
    cut_past = frame(5, DEVICE, body, b"".join(past(2))[:-1])
    long_past = frame(5, DEVICE, body, b"".join(past(17)))
    short_device = frame(5, DEVICE[:15], body)
    extra_key = b"\xa6" + good_frame[1:] + b"\x61x\x00"
    unpadded = good_frame + bytes(-len(good_frame) % PAD)
    return [
        refused("another record", good, record_id=OTHER_ID),
        refused("another product", good, product="chat"),
        refused("another master key", envelope(OTHER_MASTER_KEY, "example", ID, nonce(1), padded(good_frame))),
        refused("a changed nonce", flipped(1)),
        refused("a changed ciphertext", flipped(25)),
        refused("a changed tag", flipped(len(good) - 1)),
        refused("one byte short", good[:-1]),
        refused("nothing", b""),
        refused("only a version", b"\x01"),
        refused("version 0", b"\x00" + good[1:]),
        refused("version 2", b"\x02" + good[1:], says="newer"),
        refused("no mark before the padding", sealed(unpadded)),
        refused("a block of padding too many", sealed(padded(good_frame) + bytes(PAD))),
        refused("a counter that is not in the shortest form", sealed(padded(wide_counter))),
        refused("the keys in another order", sealed(padded(other_order))),
        refused("a device id of 15 bytes", sealed(padded(short_device))),
        refused("no name", sealed(padded(no_name))),
        refused("a name of 7 bytes", sealed(padded(short_name))),
        refused("no list of versions below it", sealed(padded(no_past))),
        refused("a version below it that is cut off", sealed(padded(cut_past))),
        refused("seventeen versions below it", sealed(padded(long_past))),
        refused("a sixth key", sealed(padded(extra_key))),
        refused("something after the body", sealed(padded(good_frame + b"\x00\x01"))),
        refused("zeros only", sealed(bytes(PAD))),
    ]


def document():
    text = b'{"name":"Example","value":"caf\xc3\xa9"}'
    return {
        "format": "beebeeb/records/v1",
        "generator": "test-vectors/tools/make_records_vectors.py",
        "master_key": MASTER_KEY.hex(),
        "max_body_len": MAX_BODY,
        "body_pattern": "byte i is (i * 7 + 3) mod 251",
        "keys": [
            {"product": product, "key": records_key(MASTER_KEY, product).hex()}
            for product in ("a", "chat", "example", "a-product-with-the-longest-name1")
        ],
        "records": [
            record(1, "a short body", 1, text),
            record(2, "an empty body, counter 0", 0, b""),
            record(3, "a body that ends like padding, counter 23", 23, b"\x80\x00\x00"),
            record(4, "counter 24", 24, b"x"),
            record(5, "counter 255, another record", 255, b"x", record_id=OTHER_ID),
            record(6, "counter 256, another product", 256, b"x", product="chat"),
            record(7, "counter 65535, one block exactly full", 65535, pattern(256 - 43 - 1)),
            record(8, "counter 65536, one byte into the second block", 65536, pattern(256 - 45)),
            record(9, "counter 2^32 - 1", (1 << 32) - 1, b"x"),
            record(10, "counter 2^32", 1 << 32, b"x"),
            record(11, "the highest counter", (1 << 64) - 1, b"x"),
            record(12, "4,000 bytes", 1_000_043, pattern(4000), whole=False),
            record(13, "the largest body with the highest counter and the longest past", (1 << 64) - 1,
                   pattern(MAX_BODY), whole=False, below=past(16)),
            record(14, "built on one version", 2, text, below=past(1)),
            record(15, "built on three versions", 4, text, below=past(3)),
            record(16, "built on as many versions as fit", 17, text, below=past(16)),
        ],
        "refused": refusals(),
    }


def rendered():
    check_primitives()
    return json.dumps(document(), indent=2, ensure_ascii=True) + "\n"


def matches(path, expected):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read() == expected


def main(argv):
    if len(argv) == 2 and not argv[1].startswith("-"):
        with open(argv[1], "w", encoding="utf-8", newline="") as f:
            f.write(rendered())
        return 0
    if len(argv) == 3 and argv[1] == "--check":
        if matches(argv[2], rendered()):
            print(argv[2] + " matches its generator")
            return 0
        print(argv[2] + " is not what make_records_vectors.py writes", file=sys.stderr)
        return 1
    if len(argv) == 3 and argv[1] == "--self-test":
        expected = rendered()
        with open(argv[2], encoding="utf-8", newline="") as f:
            text = f.read()
        if text != expected:
            print("self-test: the committed file does not match its generator: fix that first", file=sys.stderr)
            return 1
        match = re.search(r'("envelope":\s*")([0-9a-f])', text)
        digit = "%x" % ((int(match.group(2), 16) + 1) % 16)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", suffix=".json") as copy:
            copy.write(text[: match.start(2)] + digit + text[match.end(2):])
            copy.flush()
            if matches(copy.name, expected):
                print("self-test: --check accepted an edited envelope: the check cannot go red", file=sys.stderr)
                return 1
        print("self-test: an edited envelope is rejected, the committed file is accepted")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
