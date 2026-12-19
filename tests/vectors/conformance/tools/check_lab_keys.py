#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Every key of every `lab-keys*.json` under cases/ is one that tools/build.py derives from the corpus's published seed.

    python3 -I tools/check_lab_keys.py --noble-dir DIR [--self-test]

A key file of the corpus that holds a key the seed does not give would be a key someone holds in private, beside a corpus
whose every other key is public by construction. build.py names the keys it derives (LAB_KEY_NAMES); this check reads
each key file under cases/, derives the public key of each named key (Ed25519 with the `cryptography` package, ML-DSA-87
by tools/mldsa87-sign.mjs under --noble-dir), and refuses a file with an entry whose public key is not one of them.
--self-test also plants an entry with a random key and requires its refusal. Exit 0 all derived, 1 an entry is not, 2 usage."""
import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build  # noqa: E402


def derived(noble_dir):
    """{algorithm: {base64 public key: key name}}"""
    out = {"ed25519": {}, "mldsa87": {}}
    for name in build.LAB_KEY_NAMES["ed25519"]:
        out["ed25519"][build.b64(build.ed_key(name)[1])] = name
    ml = build.Mldsa(noble_dir)
    asked = [(name, ml.ask(name, None)) for name in build.LAB_KEY_NAMES["mldsa87"]]
    ml.resolve()
    for name, index in asked:
        out["mldsa87"][build.b64(ml.public(index))] = name
    return out


def key_files():
    found = []
    for folder, dirs, files in os.walk(build.CASES):
        dirs.sort()
        found.extend(os.path.join(folder, n) for n in sorted(files) if n.startswith("lab-keys") and n.endswith(".json"))
    return found


def not_derived(entries, known):
    """The entries (key_id, algorithm, public key) whose public key is not derived."""
    return [(e.get("key_id"), e.get("algorithm"), e.get("public_key")) for e in entries
            if e.get("public_key") not in known.get(e.get("algorithm"), {})]


def main(argv):
    if "--noble-dir" not in argv or argv.index("--noble-dir") + 1 >= len(argv):
        print("usage: check_lab_keys.py --noble-dir DIR [--self-test]", file=sys.stderr)
        return 2
    known = derived(argv[argv.index("--noble-dir") + 1])
    bad, total, files = [], 0, key_files()
    for path in files:
        with open(path, encoding="utf-8") as handle:
            entries = json.load(handle)["entries"]
        total += len(entries)
        bad.extend((os.path.relpath(path, build.ROOT),) + hit for hit in not_derived(entries, known))
    for hit in bad:
        print("not derived from the corpus seed: %s: %s (%s) %s" % (hit[0], hit[1], hit[2], (hit[3] or "")[:24]))
    print("lab-keys files %d, entries %d, not derived %d" % (len(files), total, len(bad)))
    if "--self-test" in argv:
        planted = {"key_id": "planted", "algorithm": "ed25519",
                   "public_key": base64.b64encode(os.urandom(32)).decode("ascii")}
        refused = not_derived([planted], known) == [("planted", "ed25519", planted["public_key"])]
        kept = not_derived([{"algorithm": "ed25519", "public_key": next(iter(known["ed25519"]))}], known) == []
        print("self-test: planted key refused %s, derived key kept %s" % (refused, kept))
        if not (refused and kept):
            return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
