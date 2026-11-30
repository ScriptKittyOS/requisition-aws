# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Writes the two files that verify_release_sums.py reads, from what any ML-DSA-87 signer gives back. It holds no key
and signs nothing: the signature is made by the release key's own tool, for example

  openssl pkeyutl -sign -rawin -inkey KEY.pem -in RELEASE-SHA256SUMS -out sums.sig          (OpenSSL 3.5 or later)
  aws kms sign --key-id KEY --signing-algorithm ML_DSA_SHAKE_256 --message-type RAW \\
      --message fileb://RELEASE-SHA256SUMS --output text --query Signature | base64 -d > sums.sig

Both make the pure ML-DSA-87 signature (FIPS 204) with the empty context over the file's exact bytes.

  python3 -I wrap_release_signature.py key --public-key PUB --status release|test --label TEXT > RELEASE-KEYS.json
  python3 -I wrap_release_signature.py wrap --sums RELEASE-SHA256SUMS --public-key PUB --raw-signature sums.sig \\
      > RELEASE-SHA256SUMS.mldsa87.json

PUB is the public key as the raw 2,592 bytes or as its DER SubjectPublicKeyInfo (`openssl pkey -pubout -outform DER`,
or the bytes of `aws kms get-public-key`). Standard library only; reads the files named, writes standard output."""

import argparse
import base64
import hashlib
import json
import pathlib
import sys

PUBLIC_KEY_BYTES = 2592
SIGNATURE_BYTES = 4627
# DER SubjectPublicKeyInfo prefix for id-ml-dsa-87 (OID 2.16.840.1.101.3.4.3.19, RFC 9881) and a 2,592-byte key
SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")


def raw_public_key(path):
    data = pathlib.Path(path).read_bytes()
    if len(data) == PUBLIC_KEY_BYTES:
        return data
    if len(data) == len(SPKI_PREFIX) + PUBLIC_KEY_BYTES and data.startswith(SPKI_PREFIX):
        return data[len(SPKI_PREFIX):]
    raise SystemExit(f"{path}: neither a raw ML-DSA-87 public key nor its DER SubjectPublicKeyInfo")


def dump(value):
    sys.stdout.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("key")
    key.add_argument("--public-key", required=True)
    key.add_argument("--status", required=True, choices=["release", "test"])
    key.add_argument("--label", required=True)
    wrap = sub.add_parser("wrap")
    wrap.add_argument("--sums", required=True)
    wrap.add_argument("--public-key", required=True)
    wrap.add_argument("--raw-signature", required=True)
    args = parser.parse_args(argv)
    raw = raw_public_key(args.public_key)
    key_sha256 = hashlib.sha256(raw).hexdigest()
    if args.command == "key":
        if not (1 <= len(args.label) <= 200 and all(" " <= c <= "~" and c not in "\"\\" for c in args.label)):
            raise SystemExit("--label: 1 to 200 printable ASCII characters without quote or backslash")
        dump({"format": "requisition-release-keys/v1",
              "keys": [{"algorithm": "ML-DSA-87", "status": args.status, "label": args.label,
                        "key_sha256": key_sha256, "public_key": base64.b64encode(raw).decode("ascii")}]})
        return 0
    signature = pathlib.Path(args.raw_signature).read_bytes()
    if len(signature) != SIGNATURE_BYTES:
        raise SystemExit(f"{args.raw_signature}: {len(signature)} bytes, an ML-DSA-87 signature is {SIGNATURE_BYTES}")
    sums = pathlib.Path(args.sums)
    dump({"format": "requisition-release-sums-signature/v1", "algorithm": "ML-DSA-87", "context": "",
          "signed_file": sums.name, "signed_sha256": hashlib.sha256(sums.read_bytes()).hexdigest(),
          "key_sha256": key_sha256, "signature": base64.b64encode(signature).decode("ascii")})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
