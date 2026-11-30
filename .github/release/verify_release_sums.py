# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Checks the post-quantum signature on a release's list of digests. Standard library only, plus the vendored
pure-Python ML-DSA verifier (mldsa-py 1.0.1), which is read by path and refused unless its SHA-256 is the pinned one.
Offline: opens no network connection.

  python3 -I verify_release_sums.py --sums RELEASE-SHA256SUMS --signature RELEASE-SHA256SUMS.mldsa87.json \\
      --keys RELEASE-KEYS.json --mldsa verifier/vendor/mldsa.py [--expect-key KEY_SHA256] [--allow-test-keys]
      [--release-key KEY_SHA256]

What is signed: the exact bytes of the digest list (RELEASE-SHA256SUMS), with ML-DSA-87 (FIPS 204, the pure form,
empty context string), by a release key. RELEASE-SHA256SUMS.mldsa87.json holds the signature:
  {"format": "requisition-release-sums-signature/v1", "algorithm": "ML-DSA-87", "context": "",
   "signed_file": "RELEASE-SHA256SUMS", "signed_sha256": <hex>, "key_sha256": <hex>, "signature": <base64>}
RELEASE-KEYS.json lists the release keys:
  {"format": "requisition-release-keys/v1",
   "keys": [{"algorithm": "ML-DSA-87", "status": "release" | "test", "label": <text>,
             "key_sha256": <hex SHA-256 of the raw 2,592-byte public key>, "public_key": <base64 of that key>}]}
A key with the status "test" is refused unless --allow-test-keys is given. A key file read from the same place as the
release proves only that the two agree; --expect-key pins the key's SHA-256 obtained another way (the value printed
in the project's published release notes, or one you recorded at an earlier release), and is the check that matters.
--release-key is the release workflow's check (its publish job passes the release environment's variable
RELEASE_MLDSA87_KEY_SHA256, held outside the repository): the signature is by that key, and the key file lists exactly
that one key, with the status "release". It is a usage error beside --expect-key or --allow-test-keys.

Exit status: 0 the signature verifies; 1 it does not (or a file is not of the form above); 2 usage."""

import argparse
import base64
import binascii
import hashlib
import json
import pathlib
import sys
import types

# mldsa-py 1.0.1, src/mldsa/mldsa.py, byte for byte (the vendored file's VENDORED.md)
MLDSA_SHA256 = "0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a"
SIG_FORMAT = "requisition-release-sums-signature/v1"
KEYS_FORMAT = "requisition-release-keys/v1"
PUBLIC_KEY_BYTES = 2592
SIGNATURE_BYTES = 4627


class Refused(Exception):
    pass


def load_mldsa(path):
    source = pathlib.Path(path).read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    if digest != MLDSA_SHA256:
        raise Refused(f"{path}: SHA-256 {digest} is not the pinned mldsa-py 1.0.1 ({MLDSA_SHA256})")
    module = types.ModuleType("mldsa_vendored")
    module.__file__ = str(path)
    sys.modules["mldsa_vendored"] = module  # dataclasses resolves the module by name while the file runs
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def read_json(path):
    # the file must be exactly its canonical rendering (two-space indent, one final newline), which also refuses a
    # member name that appears twice; verify-release-sums.mjs in requisition-ts applies the same rule
    try:
        with open(path, "rb") as handle:
            text = handle.read().decode("utf-8")
        value = json.loads(text, object_pairs_hook=no_repeats)
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise Refused(f"{path}: not a readable JSON file ({error})") from None
    if not isinstance(value, dict):
        raise Refused(f"{path}: not a JSON object")
    if canonical(value) != text:
        raise Refused(f"{path}: not in its canonical form")
    return value


def canonical(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def no_repeats(pairs):
    names = [name for name, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("a member name appears twice")
    return dict(pairs)


def exact_members(value, names, where):
    if set(value) != set(names):
        raise Refused(f"{where}: members {sorted(value)} are not exactly {sorted(names)}")


def hex64(value, where):
    if not (isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)):
        raise Refused(f"{where}: not 64 lower-case hex digits")
    return value


def b64(value, size, where):
    if not isinstance(value, str):
        raise Refused(f"{where}: not a string")
    try:
        raw = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise Refused(f"{where}: not base64") from None
    if len(raw) != size or base64.b64encode(raw).decode("ascii") != value:
        raise Refused(f"{where}: not the canonical base64 of {size} bytes")
    return raw


def check(sums_path, sig_path, keys_path, mldsa_path, expect_key, allow_test, release_key=None):
    mldsa = load_mldsa(mldsa_path)
    signed = pathlib.Path(sums_path).read_bytes()
    signed_sha256 = hashlib.sha256(signed).hexdigest()

    sig = read_json(sig_path)
    exact_members(sig, ["format", "algorithm", "context", "signed_file", "signed_sha256", "key_sha256", "signature"],
                  sig_path)
    if sig["format"] != SIG_FORMAT or sig["algorithm"] != "ML-DSA-87" or sig["context"] != "":
        raise Refused(f"{sig_path}: not a {SIG_FORMAT} ML-DSA-87 signature with the empty context")
    if sig["signed_file"] != pathlib.Path(sums_path).name:
        raise Refused(f"{sig_path}: signs {sig['signed_file']!r}, not {pathlib.Path(sums_path).name!r}")
    if hex64(sig["signed_sha256"], f"{sig_path}: signed_sha256") != signed_sha256:
        raise Refused(f"{sig_path}: names SHA-256 {sig['signed_sha256']}, the file given is {signed_sha256}")
    key_sha256 = hex64(sig["key_sha256"], f"{sig_path}: key_sha256")
    signature = b64(sig["signature"], SIGNATURE_BYTES, f"{sig_path}: signature")

    keys = read_json(keys_path)
    exact_members(keys, ["format", "keys"], keys_path)
    if keys["format"] != KEYS_FORMAT or not isinstance(keys["keys"], list) or not keys["keys"]:
        raise Refused(f"{keys_path}: not a {KEYS_FORMAT} file with at least one key")
    found = None
    for index, entry in enumerate(keys["keys"]):
        where = f"{keys_path}: keys[{index}]"
        if not isinstance(entry, dict):
            raise Refused(f"{where}: not an object")
        exact_members(entry, ["algorithm", "status", "label", "key_sha256", "public_key"], where)
        if entry["algorithm"] != "ML-DSA-87" or entry["status"] not in ("release", "test"):
            raise Refused(f"{where}: algorithm must be ML-DSA-87 and status release or test")
        label = entry["label"]
        if not (isinstance(label, str) and 1 <= len(label) <= 200
                and all(" " <= c <= "~" and c not in "\"\\" for c in label)):
            raise Refused(f"{where}: label is not 1 to 200 printable ASCII characters without quote or backslash")
        raw = b64(entry["public_key"], PUBLIC_KEY_BYTES, f"{where}: public_key")
        if hashlib.sha256(raw).hexdigest() != hex64(entry["key_sha256"], f"{where}: key_sha256"):
            raise Refused(f"{where}: key_sha256 is not the SHA-256 of public_key")
        if entry["key_sha256"] == key_sha256:
            if found is not None:
                raise Refused(f"{keys_path}: the key {key_sha256} is listed twice")
            found = (entry, raw)
    if found is None:
        raise Refused(f"{keys_path}: lists no key {key_sha256} (the key the signature names)")
    entry, raw = found
    if entry["status"] == "test" and not allow_test:
        raise Refused(f"the signing key {key_sha256} is a test key ({entry['label']}); a release is never signed by one")
    if expect_key is not None and key_sha256 != expect_key:
        raise Refused(f"the signing key is {key_sha256}, not the expected {expect_key}")
    if release_key is not None:
        if key_sha256 != release_key:
            raise Refused(f"the signing key is {key_sha256}, not the release key {release_key}")
        # its status is release: a test key was refused above, and --allow-test-keys is refused beside this option
        if len(keys["keys"]) != 1:
            raise Refused(f"{keys_path}: does not list exactly the one release key {release_key} "
                          f"(it lists {len(keys['keys'])} keys)")

    key = mldsa.VerificationKey(raw, parameters=mldsa.ParameterSet.ML_DSA_87)
    try:
        key.verify(signature, signed, context=b"")
    except mldsa.VerificationError:
        raise Refused(f"the ML-DSA-87 signature does not verify over {sums_path} (SHA-256 {signed_sha256})") from None
    return f"PASS: {sums_path} (SHA-256 {signed_sha256}) is signed with ML-DSA-87 by key {key_sha256} " \
           f"({entry['status']}: {entry['label']})"


class Once(argparse.Action):
    """An option that may be given once: a second value is a usage error, never a silent replacement."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} is given more than once")
        setattr(namespace, self.dest, values)


def main(argv):
    parser = argparse.ArgumentParser(description="Check the ML-DSA-87 signature on RELEASE-SHA256SUMS.")
    parser.add_argument("--sums", required=True)
    parser.add_argument("--signature", required=True)
    parser.add_argument("--keys", required=True)
    parser.add_argument("--mldsa", required=True, help="the vendored mldsa.py (mldsa-py 1.0.1)")
    parser.add_argument("--expect-key", help="the SHA-256 of the release key's raw public key, obtained another way")
    parser.add_argument("--allow-test-keys", action="store_true")
    parser.add_argument("--release-key", action=Once,
                        help="the release key's SHA-256, held outside the repository (the workflow's)")
    args = parser.parse_args(argv)
    for name, value in (("--expect-key", args.expect_key), ("--release-key", args.release_key)):
        if value is not None:
            try:
                hex64(value, name)
            except Refused as error:
                parser.error(str(error))
    if args.release_key is not None and (args.expect_key is not None or args.allow_test_keys):
        parser.error("--release-key is never given beside --expect-key or --allow-test-keys")
    try:
        print(check(args.sums, args.signature, args.keys, args.mldsa, args.expect_key, args.allow_test_keys,
                    args.release_key))
    except (Refused, OSError) as error:
        print(f"FAIL: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
