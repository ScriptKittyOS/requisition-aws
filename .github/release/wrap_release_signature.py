# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Writes the files that verify_release_sums.py reads, from what any ML-DSA-87 signer gives back. It holds no key
and signs nothing: the signature is made by the release key's own tool, for example

  openssl pkeyutl -sign -rawin -inkey KEY.pem -in RELEASE-SHA256SUMS -out sums.sig          (OpenSSL 3.5 or later)
  aws kms sign --key-id KEY --signing-algorithm ML_DSA_SHAKE_256 --message-type RAW \\
      --message fileb://RELEASE-SHA256SUMS --output text --query Signature | base64 -d > sums.sig

Both make the pure ML-DSA-87 signature (FIPS 204) with the empty context over the file's exact bytes.

  python3 -I wrap_release_signature.py key --public-key PUB --status release|standby|test --label TEXT \\
      > RELEASE-KEYS.json
  python3 -I wrap_release_signature.py add --keys RELEASE-KEYS.json --public-key PUB --status release|standby|test \\
      --label TEXT > NEW-RELEASE-KEYS.json
  python3 -I wrap_release_signature.py retire --keys RELEASE-KEYS.json --key-sha256 HEX --signed-sha256 HEX \\
      [--signed-sha256 HEX ...] > NEW-RELEASE-KEYS.json
  python3 -I wrap_release_signature.py wrap --sums RELEASE-SHA256SUMS --public-key PUB --raw-signature sums.sig \\
      > RELEASE-SHA256SUMS.mldsa87.json
  python3 -I wrap_release_signature.py transition --keys RELEASE-KEYS.json --retired-key-sha256 HEX \\
      --new-key-sha256 HEX --date YYYY-MM-DD > RELEASE-KEY-TRANSITION.json
  python3 -I wrap_release_signature.py wrap-transition --statement RELEASE-KEY-TRANSITION.json \\
      --raw-signature transition.sig > RELEASE-KEY-TRANSITION.mldsa87.json
  python3 -I wrap_release_signature.py tag-statement --tag vV [--repository DIR] > RELEASE-TAG.json
  python3 -I wrap_release_signature.py wrap-tag --statement RELEASE-TAG.json --public-key PUB \\
      --raw-signature tag.sig > RELEASE-TAG.mldsa87.json
  python3 -I wrap_release_signature.py revocation --keys RELEASE-KEYS.json --revoked-key-sha256 HEX \\
      --standby-key-sha256 HEX --date YYYY-MM-DD > RELEASE-KEY-REVOCATION.json
  python3 -I wrap_release_signature.py wrap-revocation --statement RELEASE-KEY-REVOCATION.json \\
      --raw-signature revocation.sig > RELEASE-KEY-REVOCATION.mldsa87.json

`key`, `add` and `retire` write a key file of the format requisition-release-keys/v2 (`add` and `retire` read v1 or
v2). `retire` gives a key the status retired with the SHA-256 of each digest list it signed: verify_release_sums.py
accepts its signature on those lists only. `transition` writes the statement in which the retired key names its
successor (both must be in the key file, retired and release); `wrap-transition` wraps the retired key's signature of
that statement. `tag-statement` writes the statement the release key signs for a release tag, read from the
repository's git objects (verify_release_sums.py derives the same bytes and refuses any other; both refuse a
repository holding a replace ref, a grafts file or a shallow history); `wrap-tag` wraps the
release key's signature of it. `revocation` writes the statement in which the standby key revokes the release key
(the standby key must be in the key file with the status standby, the revoked key with the status release);
`wrap-revocation` wraps the standby key's signature of it. PUB is the public key as the raw 2,592 bytes, as its DER
SubjectPublicKeyInfo (`openssl pkey -pubout -outform DER`, or the bytes of `aws kms get-public-key`), or as that DER in
a PEM "PUBLIC KEY" block. `key` and `add` take --expect-spki-sha256 HEX: the SHA-256 of the key's DER
SubjectPublicKeyInfo obtained another way; the key is refused unless it has that value. Standard library only (and
git, for `tag-statement`); reads the files named, writes standard output."""

import argparse
import base64
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

PUBLIC_KEY_BYTES = 2592
SIGNATURE_BYTES = 4627
# DER SubjectPublicKeyInfo prefix for id-ml-dsa-87 (OID 2.16.840.1.101.3.4.3.19, RFC 9881) and a 2,592-byte key
SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
KEYS_V1 = "requisition-release-keys/v1"
KEYS_V2 = "requisition-release-keys/v2"
HEX64 = re.compile(r"[0-9a-f]{64}")
PEM = re.compile(rb"-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----\r?\n?")
TAG_NAME = re.compile(r"v[0-9A-Za-z][0-9A-Za-z._+-]{0,126}")


def raw_public_key(path, expect_spki_sha256=None):
    data = pathlib.Path(path).read_bytes()
    pem = PEM.fullmatch(data)
    if pem is not None:
        data = base64.b64decode(b"".join(pem.group(1).split()), validate=True)
    if len(data) == PUBLIC_KEY_BYTES:
        raw = data
    elif len(data) == len(SPKI_PREFIX) + PUBLIC_KEY_BYTES and data.startswith(SPKI_PREFIX):
        raw = data[len(SPKI_PREFIX):]
    else:
        raise SystemExit(f"{path}: neither a raw ML-DSA-87 public key nor its DER SubjectPublicKeyInfo (or PEM)")
    if expect_spki_sha256 is not None:
        have = hashlib.sha256(SPKI_PREFIX + raw).hexdigest()
        if have != hex64(expect_spki_sha256, "--expect-spki-sha256"):
            raise SystemExit(f"{path}: the SHA-256 of its DER SubjectPublicKeyInfo is {have}, not the expected "
                             f"{expect_spki_sha256}")
    return raw


def dump(value):
    sys.stdout.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def hex64(value, name):
    if not HEX64.fullmatch(value):
        raise SystemExit(f"{name}: not 64 lower-case hex digits")
    return value


def entry(public_key, status, label, expect_spki_sha256=None):
    if not (1 <= len(label) <= 200 and all(" " <= c <= "~" and c not in "\"\\" for c in label)):
        raise SystemExit("--label: 1 to 200 printable ASCII characters without quote or backslash")
    raw = raw_public_key(public_key, expect_spki_sha256)
    return {"algorithm": "ML-DSA-87", "status": status, "label": label,
            "key_sha256": hashlib.sha256(raw).hexdigest(), "public_key": base64.b64encode(raw).decode("ascii")}


def read_keys(path):
    keys = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if keys.get("format") not in (KEYS_V1, KEYS_V2) or not isinstance(keys.get("keys"), list):
        raise SystemExit(f"{path}: not a {KEYS_V1} or {KEYS_V2} file")
    return keys["keys"]


def find(keys, key_sha256, path):
    found = [k for k in keys if k.get("key_sha256") == key_sha256]
    if len(found) != 1:
        raise SystemExit(f"{path}: lists the key {key_sha256} {len(found)} times, not once")
    return found[0]


def calendar_date(value):
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError(value)
        datetime.date.fromisoformat(value)
    except ValueError:
        raise SystemExit("--date: not a calendar date YYYY-MM-DD") from None
    return value


def git(repository, *args, input=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    feed = {"input": input} if input is not None else {"stdin": subprocess.DEVNULL}
    done = subprocess.run(["git", "--no-replace-objects", "-C", repository, *args], env=env, **feed,
                          capture_output=True, check=False)
    if done.returncode != 0:
        raise SystemExit(f"git {' '.join(args)}: {done.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return done.stdout


def repository_refusal(repository, refuse):
    """Refuses a repository in which git would show other objects or another history than its objects hold: a ref under
    refs/replace/ (any; git shows, and a checkout writes, the replacement), a grafts file (git walks other parents than
    the commits name; a dangling symbolic link counts) or a shallow history (a clone made with --depth)."""
    refs = git(repository, "for-each-ref", "--format=%(refname)", "refs/replace/").split()
    if refs:
        names = ", ".join(ref.decode("utf-8", "replace") for ref in refs[:5]) + (" ..." if len(refs) > 5 else "")
        raise refuse(f"{repository} holds replace refs ({names}): git would show, and a checkout would write, other "
                     f"objects than the ones checked here; remove them (git replace -d) or check a new clone")
    # the grafts file is info/grafts in the common git folder; the path is built here, not resolved by git, so that a
    # symbolic link there is seen even when it leads nowhere
    out = git(repository, "rev-parse", "--path-format=absolute", "--git-common-dir")
    common = out[:-1] if out.endswith(b"\n") else out
    if not common or b"\n" in common or not os.path.isabs(common):
        raise refuse(f"the git folder of {repository} could not be read")
    grafts = os.path.join(common, b"info", b"grafts")
    try:
        os.lstat(grafts)
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as error:
        raise refuse(f"the grafts file of {repository} could not be looked for ({error})") from None
    else:
        raise refuse(f"{repository} has a grafts file ({grafts.decode('utf-8', 'replace')}): git would walk other "
                     f"parents than the commits name; remove it or check a new clone")
    if git(repository, "rev-parse", "--is-shallow-repository") != b"false\n":
        raise refuse(f"{repository} is a shallow clone (its history is cut): fetch the whole history "
                     f"(git fetch --unshallow) or check a full clone")


# requisition-tree-sha384/v1, the SHA-384 of a commit's files (the release tag statement's tree_sha384):
#   1. Walk the tagged commit's tree recursively.
#   2. For each entry write one record: the octal mode as ASCII exactly as git prints it (100644, 100755 or 120000),
#      one space, the full path bytes, one NUL byte, then the 48 raw bytes of SHA-384 over the blob's bytes. A
#      symlink's blob is its target bytes.
#   3. Sort the records by full path bytes, byte order.
#   4. A submodule entry (160000) or any other mode is refused.
#   5. digest = SHA-384( "requisition-tree-sha384/v1\n" || all records concatenated ), lower-case hex in the statement.
# The blobs' bytes are read with `git cat-file --batch`, never taken from their ids, so the digest does not rest on
# git's SHA-1.
TREE_SHA384_DOMAIN = b"requisition-tree-sha384/v1\n"
TREE_MODES = (b"100644", b"100755", b"120000")
def tree_sha384(repository, commit, refuse):
    """requisition-tree-sha384/v1 of the commit's tree (see TREE_SHA384_DOMAIN), from the blobs' bytes."""
    listing = git(repository, "ls-tree", "-r", "-z", "--full-tree", "--end-of-options", commit)
    if listing and not listing.endswith(b"\0"):
        raise refuse(f"git ls-tree of {commit}: its listing does not end in a NUL byte")
    entries = []
    for item in listing.split(b"\0")[:-1]:
        meta, tab, path = item.partition(b"\t")
        fields = meta.split(b" ")
        if not tab or len(fields) != 3 or not path or not re.fullmatch(rb"[0-9a-f]{40}", fields[2]):
            raise refuse(f"git ls-tree of {commit}: an entry of an unknown form: {item[:80]!r}")
        mode, kind, blob = fields
        if mode not in TREE_MODES or kind != b"blob":
            raise refuse(f"the tree of {commit} holds {path.decode('utf-8', 'replace')!r} with the mode "
                         f"{mode.decode('ascii', 'replace')}; only 100644, 100755 and 120000 are read (a submodule, "
                         f"mode 160000, is refused)")
        entries.append((path, mode, blob))
    entries.sort()
    if len({path for path, _, _ in entries}) != len(entries):
        raise refuse(f"git ls-tree of {commit}: a path appears twice")
    out = git(repository, "cat-file", "--batch", input=b"".join(blob + b"\n" for _, _, blob in entries)) \
        if entries else b""
    digest = hashlib.sha384(TREE_SHA384_DOMAIN)
    at = 0
    for path, mode, blob in entries:
        end = out.find(b"\n", at)
        header = out[at:end].split(b" ") if end != -1 else []
        if len(header) != 3 or header[0] != blob or header[1] != b"blob" or not header[2].isdigit():
            raise refuse(f"git cat-file --batch did not give the blob {blob.decode()} ({path!r})")
        size = int(header[2])
        data = out[end + 1:end + 1 + size]
        if len(data) != size or out[end + 1 + size:end + 2 + size] != b"\n":
            raise refuse(f"git cat-file --batch gave a short blob {blob.decode()} ({path!r})")
        at = end + 2 + size
        digest.update(mode + b" " + path + b"\0" + hashlib.sha384(data).digest())
    if at != len(out):
        raise refuse(f"git cat-file --batch gave more than the blobs of {commit}")
    return digest.hexdigest()


def tag_statement(repository, tag):
    """The statement of requisition-release-tag/v1 for refs/tags/<tag>: what the release key signs for the tag."""
    if not TAG_NAME.fullmatch(tag) or ".." in tag:
        raise SystemExit(f"--tag: {tag!r} is not v<version>")
    repository_refusal(repository, SystemExit)
    tag_object = git(repository, "rev-parse", "--verify", "--end-of-options", f"refs/tags/{tag}").decode().strip()
    if git(repository, "cat-file", "-t", tag_object).decode().strip() != "tag":
        raise SystemExit(f"refs/tags/{tag} is not an annotated tag object")
    content = git(repository, "cat-file", "tag", tag_object)
    header = content.split(b"\n\n", 1)[0].split(b"\n")
    if len(header) < 3 or not re.fullmatch(rb"object [0-9a-f]{40}", header[0]) or header[1] != b"type commit" \
            or header[2] != b"tag " + tag.encode():
        raise SystemExit(f"refs/tags/{tag} does not name a commit under the name {tag}")
    commit = header[0][len(b"object "):].decode()
    tree = git(repository, "rev-parse", "--verify", "--end-of-options", commit + "^{tree}").decode().strip()
    return {"format": "requisition-release-tag/v1", "tag": tag, "tag_object": tag_object,
            "tag_object_sha384": hashlib.sha384(content).hexdigest(), "commit": commit, "tree": tree,
            "tree_sha384": tree_sha384(repository, commit, SystemExit)}


def wrapped(fmt, signed_path, key_sha256, raw_signature):
    signature = pathlib.Path(raw_signature).read_bytes()
    if len(signature) != SIGNATURE_BYTES:
        raise SystemExit(f"{raw_signature}: {len(signature)} bytes, an ML-DSA-87 signature is {SIGNATURE_BYTES}")
    signed = pathlib.Path(signed_path)
    return {"format": fmt, "algorithm": "ML-DSA-87", "context": "", "signed_file": signed.name,
            "signed_sha256": hashlib.sha256(signed.read_bytes()).hexdigest(), "key_sha256": key_sha256,
            "signature": base64.b64encode(signature).decode("ascii")}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("key")
    key.add_argument("--public-key", required=True)
    key.add_argument("--status", required=True, choices=["release", "standby", "test"])
    key.add_argument("--label", required=True)
    key.add_argument("--expect-spki-sha256")
    add = sub.add_parser("add")
    add.add_argument("--keys", required=True)
    add.add_argument("--public-key", required=True)
    add.add_argument("--status", required=True, choices=["release", "standby", "test"])
    add.add_argument("--label", required=True)
    add.add_argument("--expect-spki-sha256")
    retire = sub.add_parser("retire")
    retire.add_argument("--keys", required=True)
    retire.add_argument("--key-sha256", required=True)
    retire.add_argument("--signed-sha256", required=True, action="append")
    wrap = sub.add_parser("wrap")
    wrap.add_argument("--sums", required=True)
    wrap.add_argument("--public-key", required=True)
    wrap.add_argument("--raw-signature", required=True)
    transition = sub.add_parser("transition")
    transition.add_argument("--keys", required=True)
    transition.add_argument("--retired-key-sha256", required=True)
    transition.add_argument("--new-key-sha256", required=True)
    transition.add_argument("--date", required=True)
    wrap_transition = sub.add_parser("wrap-transition")
    wrap_transition.add_argument("--statement", required=True)
    wrap_transition.add_argument("--raw-signature", required=True)
    tag = sub.add_parser("tag-statement")
    tag.add_argument("--tag", required=True)
    tag.add_argument("--repository", default=".")
    wrap_tag = sub.add_parser("wrap-tag")
    wrap_tag.add_argument("--statement", required=True)
    wrap_tag.add_argument("--public-key", required=True)
    wrap_tag.add_argument("--raw-signature", required=True)
    revocation = sub.add_parser("revocation")
    revocation.add_argument("--keys", required=True)
    revocation.add_argument("--revoked-key-sha256", required=True)
    revocation.add_argument("--standby-key-sha256", required=True)
    revocation.add_argument("--date", required=True)
    wrap_revocation = sub.add_parser("wrap-revocation")
    wrap_revocation.add_argument("--statement", required=True)
    wrap_revocation.add_argument("--raw-signature", required=True)
    args = parser.parse_args(argv)

    if args.command == "key":
        dump({"format": KEYS_V2, "keys": [entry(args.public_key, args.status, args.label, args.expect_spki_sha256)]})
    elif args.command == "add":
        keys = read_keys(args.keys)
        new = entry(args.public_key, args.status, args.label, args.expect_spki_sha256)
        if any(k.get("key_sha256") == new["key_sha256"] for k in keys):
            raise SystemExit(f"{args.keys}: already lists the key {new['key_sha256']}")
        dump({"format": KEYS_V2, "keys": keys + [new]})
    elif args.command == "retire":
        keys = read_keys(args.keys)
        old = find(keys, hex64(args.key_sha256, "--key-sha256"), args.keys)
        signed = [hex64(value, "--signed-sha256") for value in args.signed_sha256]
        if len(signed) != len(set(signed)):
            raise SystemExit("--signed-sha256: a digest list is named twice")
        old["status"] = "retired"
        old["signed_sha256"] = signed
        dump({"format": KEYS_V2, "keys": keys})
    elif args.command == "wrap":
        raw = raw_public_key(args.public_key)
        dump(wrapped("requisition-release-sums-signature/v1", args.sums, hashlib.sha256(raw).hexdigest(),
                     args.raw_signature))
    elif args.command == "transition":
        keys = read_keys(args.keys)
        retired = find(keys, hex64(args.retired_key_sha256, "--retired-key-sha256"), args.keys)
        new = find(keys, hex64(args.new_key_sha256, "--new-key-sha256"), args.keys)
        if retired["status"] != "retired" or new["status"] != "release":
            raise SystemExit(f"{args.keys}: the retired key must have the status retired and the new key release")
        calendar_date(args.date)
        dump({"format": "requisition-release-key-transition/v1", "algorithm": "ML-DSA-87",
              "retired_key_sha256": retired["key_sha256"], "new_key_sha256": new["key_sha256"], "date": args.date})
    elif args.command == "wrap-transition":
        statement = json.loads(pathlib.Path(args.statement).read_text(encoding="utf-8"))
        dump(wrapped("requisition-release-key-transition-signature/v1", args.statement,
                     hex64(statement["retired_key_sha256"], "the statement's retired_key_sha256"),
                     args.raw_signature))
    elif args.command == "tag-statement":
        dump(tag_statement(args.repository, args.tag))
    elif args.command == "wrap-tag":
        statement = json.loads(pathlib.Path(args.statement).read_text(encoding="utf-8"))
        if statement.get("format") != "requisition-release-tag/v1":
            raise SystemExit(f"{args.statement}: not a requisition-release-tag/v1 statement")
        raw = raw_public_key(args.public_key)
        dump(wrapped("requisition-release-tag-signature/v1", args.statement, hashlib.sha256(raw).hexdigest(),
                     args.raw_signature))
    elif args.command == "revocation":
        keys = read_keys(args.keys)
        revoked = find(keys, hex64(args.revoked_key_sha256, "--revoked-key-sha256"), args.keys)
        standby = find(keys, hex64(args.standby_key_sha256, "--standby-key-sha256"), args.keys)
        if revoked["status"] != "release" or standby["status"] != "standby":
            raise SystemExit(f"{args.keys}: the revoked key must have the status release and the standby key standby")
        dump({"format": "requisition-release-key-revocation/v1", "algorithm": "ML-DSA-87",
              "revoked_key_sha256": revoked["key_sha256"], "standby_key_sha256": standby["key_sha256"],
              "date": calendar_date(args.date)})
    else:
        statement = json.loads(pathlib.Path(args.statement).read_text(encoding="utf-8"))
        dump(wrapped("requisition-release-key-revocation-signature/v1", args.statement,
                     hex64(statement["standby_key_sha256"], "the statement's standby_key_sha256"),
                     args.raw_signature))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
