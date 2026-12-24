#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

python3 -c 'import cryptography' || {
  echo "Python package 'cryptography' is required" >&2
  exit 1
}
python3 -c 'import argon2' || {
  echo "Python package 'argon2-cffi' is required (the folder-link vector writer imports it)" >&2
  exit 1
}

vector_tmp=$(mktemp -d "${TMPDIR:-/tmp}/beebeeb-vectors.XXXXXX")
trap 'rm -rf "$vector_tmp"' EXIT
cp -R test-vectors "$vector_tmp/test-vectors"

export PYTHONDONTWRITEBYTECODE=1

python3 "$vector_tmp/test-vectors/tools/check_key_proof.py" "$vector_tmp/test-vectors/vectors.json"
python3 "$vector_tmp/test-vectors/tools/check_version_metadata.py" "$vector_tmp/test-vectors/vectors.json"
python3 "$vector_tmp/test-vectors/tools/jitter_port.py"
python3 "$vector_tmp/test-vectors/tools/make_upper_repair_vectors.py" "$vector_tmp/test-vectors/vectors.json"

python3 "$vector_tmp/test-vectors/tools/make_owner_file_key_vector.py" "$vector_tmp/test-vectors/vectors.json"
cmp test-vectors/vectors.json "$vector_tmp/test-vectors/vectors.json"

# SF-0003: the folder-link writer must leave a current vectors.json byte-identical, document
# version included. It resolves the file relative to itself, so run a copy inside the temp tree.
# No -I: it imports third-party packages, and -I drops the user site where CI's pip installs them.
mkdir "$vector_tmp/scripts"
cp scripts/gen-folder-link-vectors.py "$vector_tmp/scripts/gen-folder-link-vectors.py"
python3 "$vector_tmp/scripts/gen-folder-link-vectors.py" --write >/dev/null
cmp test-vectors/vectors.json "$vector_tmp/test-vectors/vectors.json"

python3 "$vector_tmp/test-vectors/tools/make_direct_transfer_vectors.py" "$vector_tmp/test-vectors/direct_transfer.json"
cmp test-vectors/direct_transfer.json "$vector_tmp/test-vectors/direct_transfer.json"

python3 "$vector_tmp/test-vectors/tools/make_direct_upload_vectors.py" "$vector_tmp/test-vectors/direct_upload.json"
cmp test-vectors/direct_upload.json "$vector_tmp/test-vectors/direct_upload.json"

python3 "$vector_tmp/test-vectors/tools/make_direct_upload_pipeline_vectors.py"
cmp test-vectors/direct_upload_pipeline.json "$vector_tmp/test-vectors/direct_upload_pipeline.json"

python3 "$vector_tmp/test-vectors/tools/gen_name_clash_v1.py" "$vector_tmp/test-vectors/name_clash_v1.json"
cmp test-vectors/name_clash_v1.json "$vector_tmp/test-vectors/name_clash_v1.json"

python3 -I "$vector_tmp/test-vectors/tools/make_kept_key_vectors.py" "$vector_tmp/test-vectors/kept_key.json"
cmp test-vectors/kept_key.json "$vector_tmp/test-vectors/kept_key.json"

python3 "$vector_tmp/test-vectors/tools/gen_case_fold_table.py" "$vector_tmp/case_fold.rs"
cmp beebeeb-core/src/name_tag/case_fold.rs "$vector_tmp/case_fold.rs"

# The screen-lock check record (two-level lock): an independent Argon2id / HKDF / AES-GCM
# implementation must write the committed file byte for byte, and its check must be able to go red.
python3 "$vector_tmp/test-vectors/tools/make_screen_lock_vectors.py" --check test-vectors/screen_lock.json
python3 "$vector_tmp/test-vectors/tools/make_screen_lock_vectors.py" --self-test test-vectors/screen_lock.json

# The password copy of the master key: same pair of checks.
python3 "$vector_tmp/test-vectors/tools/make_password_wrap_vectors.py" --check test-vectors/password_wrap.json
python3 "$vector_tmp/test-vectors/tools/make_password_wrap_vectors.py" --self-test test-vectors/password_wrap.json

# The master key sealed for one device and the app PIN record: same pair of checks.
python3 "$vector_tmp/test-vectors/tools/make_device_keys_vectors.py" --check test-vectors/device_keys.json
python3 "$vector_tmp/test-vectors/tools/make_device_keys_vectors.py" --self-test test-vectors/device_keys.json

# The local-seal vectors (recovery snapshot and scratch stream): an independent HKDF / AES-GCM
# implementation of the design note must write the committed file byte for byte, and its check must be able to go red.
python3 "$vector_tmp/test-vectors/tools/make_local_seal_vectors.py" --check test-vectors/local_seal.json
python3 "$vector_tmp/test-vectors/tools/make_local_seal_vectors.py" --self-test test-vectors/local_seal.json

# The records: a standard-library implementation of "Sealing" in beebeeb-records/README.md. Same pair of checks.
python3 "$vector_tmp/test-vectors/tools/make_records_vectors.py" --check test-vectors/records_v1.json
python3 "$vector_tmp/test-vectors/tools/make_records_vectors.py" --self-test test-vectors/records_v1.json
# The v3 device-link QR and scan seal, and the Approval key proof: same pair of checks.
python3 "$vector_tmp/test-vectors/tools/make_device_link_v3_vectors.py" --check test-vectors/device_link_v3.json
python3 "$vector_tmp/test-vectors/tools/make_device_link_v3_vectors.py" --self-test test-vectors/device_link_v3.json
# The Pass key entry: an independent HKDF / AES-GCM read of the envelopes Pass wrote, and the fixed ids.
python3 - test-vectors/key_entry_v1.json --check <<'PY'
import base64, copy, hashlib, hmac, json, sys, uuid
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def hkdf(ikm, info, n=32):
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]


def fixed_id(root, info):
    b = bytearray(hkdf(root, info, 16))
    b[6] = (b[6] & 0x0F) | 0x80
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b)))


def check(d):
    root = hkdf(bytes.fromhex(d["master_key_hex"]), b"beebeeb/product/pass/v1")
    vault = uuid.UUID(d["vault_id"]).bytes
    b64 = base64.b64decode

    def frame(key, raw, aad):
        return AESGCM(key).decrypt(raw[:12], raw[12:], aad)

    def v1(key, env, aad):
        assert env[0] == 1
        return frame(key, env[1:], aad)

    key = v1(root, b64(d["wrapped_vault_key_b64"]), b"beebeeb/pass/vault-key/v1" + vault)
    assert key.hex() == d["vault_key_hex"]
    meta = v1(key, b64(d["vault_meta_envelope_b64"]), b"beebeeb/pass/vault-meta/v1" + vault)
    assert meta.decode() == d["vault_meta_json"]
    for e in d["entries"]:
        ids = vault + uuid.UUID(e["item_id"]).bytes
        env = b64(e["envelope_b64"])
        if env[0] == 2:
            n = int.from_bytes(env[1:3], "big")
            item_key = frame(key, env[3 : 3 + n], b"beebeeb/pass/item-key/v1" + ids)
            plain = frame(item_key, env[3 + n :], b"beebeeb/pass/item/v2" + ids)
        else:
            plain = v1(key, env, b"beebeeb/pass/item/v1" + ids)
        assert plain.decode() == e["item_json"], e["name"]
    names = ["Master key", "Email", "Password", "API base", "User ID", "Created"]
    label = b"beebeeb/pass/key-entry/"
    want = {
        "vault_id": fixed_id(root, label + b"vault-id/v1"),
        "item_id": fixed_id(root, label + b"item-id/v1"),
        "field_ids": {n: fixed_id(root, label + b"field-id/v1" + n.encode()) for n in names},
    }
    return want


path, mode = sys.argv[1], sys.argv[2]
with open(path) as f:
    doc = json.load(f)
if mode == "--write-ids":
    doc["fixed_ids"] = check(doc)
    with open(path, "w") as f:
        f.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
else:
    assert check(doc) == doc["fixed_ids"], "fixed ids differ"
    # The check must be able to go red.
    for change in (
        lambda d: d["fixed_ids"].update(item_id=d["fixed_ids"]["vault_id"]),
        lambda d: d.update(vault_id=str(uuid.UUID(int=1))),
        lambda d: d["entries"][0].update(item_id=str(uuid.UUID(int=1))),
    ):
        bad = copy.deepcopy(doc)
        change(bad)
        try:
            ok = check(bad) == bad["fixed_ids"]
        except (InvalidTag, AssertionError):
            ok = False
        assert not ok, "a changed vector passed"
PY

echo "all test-vector Python tools passed; generated files are unchanged"
