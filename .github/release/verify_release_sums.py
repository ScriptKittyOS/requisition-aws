# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Checks the post-quantum signatures on a release: on its tag, on its lists of digests, on the statement by which a
retired release key vouches for its successor, and on the statement by which the standby key revokes the release key.
Standard library only, plus the vendored pure-Python ML-DSA verifier (mldsa-py 1.0.1), which is read by path and
refused unless its SHA-256 is the pinned one. Offline: opens no network connection (the tag is read with git from a
local repository).

  python3 -I verify_release_sums.py --mldsa verifier/vendor/mldsa.py --keys RELEASE-KEYS.json \\
      [--tag-statement RELEASE-TAG.json --tag-signature RELEASE-TAG.mldsa87.json --tag vV [--repository DIR]
       [--expect-tag-object OID] [--expect-commit OID] [--expect-tree OID]] \\
      [--sums RELEASE-SHA256SUMS --signature RELEASE-SHA256SUMS.mldsa87.json] \\
      [--transition RELEASE-KEY-TRANSITION.json --transition-signature RELEASE-KEY-TRANSITION.mldsa87.json] \\
      [--revocation RELEASE-KEY-REVOCATION.json --revocation-signature RELEASE-KEY-REVOCATION.mldsa87.json] \\
      [--expect-key KEY_SHA256] [--expect-retired-key KEY_SHA256] [--expect-standby-key KEY_SHA256] \\
      [--allow-test-keys] [--release-key KEY_SHA256]

At least one of the four pairs is given. --sums is RELEASE-SHA256SUMS or RELEASE-SHA384SUMS; each is checked by its
own run (the release workflow runs both). The tag is checked first, then the digest list, then the statements.

The release tag (RELEASE-TAG.json) is signed by the release key once the tag is made. The statement names the tag
and the git objects it binds, and is derived from the repository, never trusted as given:
  {"format": "requisition-release-tag/v1", "tag": "vV", "tag_object": <the tag object's id, 40 hex digits>,
   "tag_object_sha384": <hex SHA-384 of the tag object's content, as `git cat-file tag` prints it>,
   "commit": <the commit the tag names, 40 hex digits>, "tree": <that commit's tree, 40 hex digits>,
   "tree_sha384": <requisition-tree-sha384/v1 of that commit's files, 96 hex digits (TREE_SHA384_DOMAIN below)>}
The check reads the tag refs/tags/vV of the repository (--repository, the current folder by default; replace objects
are not read), refuses a tag that is not an annotated tag object naming a commit, and refuses the statement unless it
is, byte for byte, the canonical rendering of those values. tree_sha384 is computed from the bytes of every file of
the commit as the repository's git objects hold them (what `git checkout` writes), so the statement does not rest on
git's SHA-1 object ids alone; files edited in the working tree after the checkout are not read and not covered. A
repository that holds a ref under refs/replace/ (git would show, and a checkout would write, the replacement), a
grafts file (git would walk other parents) or a shallow history is refused, as verify-tag.sh refuses it.
RELEASE-TAG.mldsa87.json holds its signature, with the members of a digest list's signature and the format
"requisition-release-tag-signature/v1". The signer's status decides as for a digest list, except that a retired key's
signature on a tag is always refused (it signed no tag before it was retired). The release workflow reads the signature from the git note on the tag object, in the notes
reference refs/notes/release-mldsa87, and publishes both files with the release.

What is signed: the exact bytes of a digest list, with ML-DSA-87 (FIPS 204, the pure form, empty context string), by
a release key. A digest list is in the format of `sha256sum` (RELEASE-SHA256SUMS) or `sha384sum` (RELEASE-SHA384SUMS):
one line "<digest in lower-case hex>  <file name>" per file, each name once, every line ending in a newline; a file
of another form is refused even when its signature verifies. RELEASE-SHA256SUMS.mldsa87.json (and
RELEASE-SHA384SUMS.mldsa87.json) holds the signature:
  {"format": "requisition-release-sums-signature/v1", "algorithm": "ML-DSA-87", "context": "",
   "signed_file": "RELEASE-SHA256SUMS" | "RELEASE-SHA384SUMS", "signed_sha256": <hex SHA-256 of the signed file>,
   "key_sha256": <hex>, "signature": <base64>}

RELEASE-KEYS.json lists the release keys. Two formats are read; a release writes v2 from 2026-12-03:
  {"format": "requisition-release-keys/v1",
   "keys": [{"algorithm": "ML-DSA-87", "status": "release" | "test", "label": <text>,
             "key_sha256": <hex SHA-256 of the raw 2,592-byte public key>, "public_key": <base64 of that key>}]}
  {"format": "requisition-release-keys/v2",
   "keys": [{"algorithm": "ML-DSA-87", "status": "release" | "standby" | "test", "label": <text>,
             "key_sha256": <hex>, "public_key": <base64>},
            {"algorithm": "ML-DSA-87", "status": "retired", "label": <text>, "key_sha256": <hex>,
             "public_key": <base64>, "signed_sha256": [<hex SHA-256 of each digest list the key signed>, ...]}]}
The status decides what a key's signature on a digest list is worth:
  release  accepted;
  retired  accepted only on a digest list whose SHA-256 the entry's "signed_sha256" names (the releases it signed
           before it was retired); a signature on any other list is refused, so it signs no new release;
  standby  refused: a key held apart for the day the release key is lost; it signs a release only once a new key file
           lists it with the status release;
  test     refused unless --allow-test-keys is given.

The key transition statement (RELEASE-KEY-TRANSITION.json) is signed once by the retired key, when the release key
changes, and names its successor:
  {"format": "requisition-release-key-transition/v1", "algorithm": "ML-DSA-87",
   "retired_key_sha256": <hex>, "new_key_sha256": <hex>, "date": "YYYY-MM-DD"}
RELEASE-KEY-TRANSITION.mldsa87.json holds its signature, with the members of a digest list's signature and the format
"requisition-release-key-transition-signature/v1"; its key_sha256 is the retired key. The key file (v2) must list the
retired key with the status retired and the new key with the status release (or test, with --allow-test-keys).

The revocation statement (RELEASE-KEY-REVOCATION.json) is signed by the standby key, on the day the release key is
lost or exposed, and names the release key it revokes:
  {"format": "requisition-release-key-revocation/v1", "algorithm": "ML-DSA-87",
   "revoked_key_sha256": <hex>, "standby_key_sha256": <hex>, "date": "YYYY-MM-DD"}
RELEASE-KEY-REVOCATION.mldsa87.json holds its signature, with the format
"requisition-release-key-revocation-signature/v1"; its key_sha256 is the standby key. It verifies only against a key
file that lists the signer with the status standby and the revoked key with the status release (or test, with
--allow-test-keys): the key file of the last release before the revocation. --expect-standby-key pins the signer: the
standby key's SHA-256 you recorded from that key file. Given beside a tag, a digest list or a transition statement,
a signature by the revoked key, or a statement naming it as the new key, is refused. A standby key's signature on
anything else (a tag, a digest list, a transition statement) is refused.

A key file read from the same place as the release proves only that the files agree. --expect-key pins the release
key's SHA-256 obtained another way (the value printed in the project's published release notes, or one you recorded
at an earlier release), and is the check that matters: the tag's and the digest list's signer must be that key, and
the transition statement's new key must be it. --expect-retired-key pins the transition statement's signer: give it
the key you trusted before, to learn and check the key that follows it. When a tag or a digest list and a transition
statement are given together, the tag and the list must be signed by the key the statement names as new, whatever is
pinned: a key file can list any key, so the statement is what ties them to the key you trusted. A release signed
before the transition, by the key now retired, is checked without the statement.
--release-key is the release workflow's check (its publish job passes the release environment's variable
RELEASE_MLDSA87_KEY_SHA256, held outside the repository), and needs --tag-statement or --sums: the tag or the digest
list is signed by that key; the key file lists it with the status release, lists no other release key and no test
key; and, when the key file lists a retired key, the transition statement is given, signed by a retired key it
lists, naming that key as the new one. It is a usage error beside --expect-key, --expect-retired-key,
--expect-standby-key, --allow-test-keys or --revocation.
--expect-tag-object, --expect-commit and --expect-tree (each 40 lower-case hex digits, each needing --tag-statement)
tie the tag statement to the objects the caller resolved before any check: the statement's tag_object, commit and
tree must be those values. The release workflow resolves the tag once, passes the tag object it resolved, the commit
the run was started for and the tree checked out, so that the post-quantum line vouches for the commit that is
released, not for whatever the tag named when this check read it.
Options are given in full, each value as the next argument (no abbreviation, no --option=value).

Exit status: 0 every signature given verifies; 1 one does not (or a file is not of the form above); 2 usage."""

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import types

# mldsa-py 1.0.1, src/mldsa/mldsa.py, byte for byte (the vendored file's VENDORED.md)
MLDSA_SHA256 = "0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a"
SIG_FORMAT = "requisition-release-sums-signature/v1"
KEYS_FORMATS = ("requisition-release-keys/v1", "requisition-release-keys/v2")
TRANSITION_FORMAT = "requisition-release-key-transition/v1"
TRANSITION_SIG_FORMAT = "requisition-release-key-transition-signature/v1"
TAG_FORMAT = "requisition-release-tag/v1"
TAG_SIG_FORMAT = "requisition-release-tag-signature/v1"
REVOCATION_FORMAT = "requisition-release-key-revocation/v1"
REVOCATION_SIG_FORMAT = "requisition-release-key-revocation-signature/v1"
TAG_MEMBERS = ["format", "tag", "tag_object", "tag_object_sha384", "commit", "tree", "tree_sha384"]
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
# a release tag's name: "v" and a version; no "..", no path separator, no option-like start
TAG_NAME = re.compile(r"v[0-9A-Za-z][0-9A-Za-z._+-]{0,126}")
STATUSES = {"requisition-release-keys/v1": ("release", "test"),
            "requisition-release-keys/v2": ("release", "retired", "standby", "test")}
# the digest list a signature may name, and the length of its digests in hex
DIGEST_LISTS = {"RELEASE-SHA256SUMS": 64, "RELEASE-SHA384SUMS": 96}
SIG_MEMBERS = ["format", "algorithm", "context", "signed_file", "signed_sha256", "key_sha256", "signature"]
KEY_MEMBERS = ["algorithm", "status", "label", "key_sha256", "public_key"]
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
    except (binascii.Error, ValueError):  # ValueError: a value that is not ASCII
        raise Refused(f"{where}: not base64") from None
    if len(raw) != size or base64.b64encode(raw).decode("ascii") != value:
        raise Refused(f"{where}: not the canonical base64 of {size} bytes")
    return raw


def hexn(value, size, where):
    if not (isinstance(value, str) and len(value) == size and all(c in "0123456789abcdef" for c in value)):
        raise Refused(f"{where}: not {size} lower-case hex digits")
    return value


def calendar_date(value, where):
    try:
        if not (isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value)):
            raise ValueError(value)
        datetime.date.fromisoformat(value)
    except ValueError:
        raise Refused(f"{where}: date is not a calendar date YYYY-MM-DD") from None
    return value


def git(repository, *args, input=None):
    """git's output, read without replace objects and without the caller's GIT_* settings."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    feed = {"input": input} if input is not None else {"stdin": subprocess.DEVNULL}
    try:
        done = subprocess.run(["git", "--no-replace-objects", "-C", str(repository), *args], env=env, **feed,
                              capture_output=True, check=False)
    except OSError as error:
        raise Refused(f"git could not be run ({error})") from None
    if done.returncode != 0:
        raise Refused(f"git {' '.join(args)} failed in {repository}: "
                      f"{done.stderr.decode('utf-8', 'replace').strip()[:200]}")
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
    """The statement the release key signs for the tag refs/tags/<tag> of the repository, in its canonical form."""
    if not TAG_NAME.fullmatch(tag) or ".." in tag:
        raise Refused(f"the tag name {tag!r} is not v<version>")
    repository_refusal(repository, Refused)
    tag_object = git(repository, "rev-parse", "--verify", "--end-of-options", f"refs/tags/{tag}").decode().strip()
    hexn(tag_object, 40, f"refs/tags/{tag}")
    kind = git(repository, "cat-file", "-t", tag_object).decode().strip()
    if kind != "tag":
        raise Refused(f"refs/tags/{tag} is a {kind}, not an annotated tag object")
    content = git(repository, "cat-file", "tag", tag_object)
    if hashlib.sha1(b"tag %d\0" % len(content) + content).hexdigest() != tag_object:
        raise Refused(f"the content git gives for the tag object {tag_object} is not that object's")
    lines = content.split(b"\n\n", 1)[0].split(b"\n")
    match = re.fullmatch(rb"object ([0-9a-f]{40})", lines[0])
    if match is None or lines[1:3] != [b"type commit", b"tag " + tag.encode()]:
        raise Refused(f"the tag object {tag_object} does not name a commit under the name {tag}")
    commit = match.group(1).decode()
    if git(repository, "cat-file", "-t", commit).decode().strip() != "commit":
        raise Refused(f"the tag object {tag_object} names {commit}, which is not a commit")
    tree = git(repository, "rev-parse", "--verify", "--end-of-options", f"{commit}^{{tree}}").decode().strip()
    hexn(tree, 40, f"the tree of {commit}")
    return canonical({"format": TAG_FORMAT, "tag": tag, "tag_object": tag_object,
                      "tag_object_sha384": hashlib.sha384(content).hexdigest(), "commit": commit,
                      "tree": tree, "tree_sha384": tree_sha384(repository, commit, Refused)}).encode("utf-8")


def digest_list(signed, name, where):
    """The signed bytes must be a digest list of the form its name says."""
    width = DIGEST_LISTS[name]
    if not signed.endswith(b"\n"):
        raise Refused(f"{where}: not a digest list (it is empty or its last line has no newline)")
    names = []
    for line in signed[:-1].split(b"\n"):
        match = re.fullmatch(rb"([0-9a-f]+)  ([A-Za-z0-9._+-]+)", line)
        if match is None or len(match.group(1)) != width:
            raise Refused(f"{where}: a line is not '<{width} lower-case hex digits>  <file name>': {line[:120]!r}")
        names.append(match.group(2))
    if len(names) != len(set(names)):
        raise Refused(f"{where}: names a file twice")


def read_signature(sig_path, signed_path, signed, fmt):
    sig = read_json(sig_path)
    exact_members(sig, SIG_MEMBERS, sig_path)
    if sig["format"] != fmt or sig["algorithm"] != "ML-DSA-87" or sig["context"] != "":
        raise Refused(f"{sig_path}: not a {fmt} ML-DSA-87 signature with the empty context")
    if sig["signed_file"] != pathlib.Path(signed_path).name:
        raise Refused(f"{sig_path}: signs {sig['signed_file']!r}, not {pathlib.Path(signed_path).name!r}")
    signed_sha256 = hashlib.sha256(signed).hexdigest()
    if hex64(sig["signed_sha256"], f"{sig_path}: signed_sha256") != signed_sha256:
        raise Refused(f"{sig_path}: names SHA-256 {sig['signed_sha256']}, the file given is {signed_sha256}")
    key_sha256 = hex64(sig["key_sha256"], f"{sig_path}: key_sha256")
    signature = b64(sig["signature"], SIGNATURE_BYTES, f"{sig_path}: signature")
    return key_sha256, signature


def read_keys(keys_path):
    """The key file's entries, by key_sha256: (entry, raw public key)."""
    keys = read_json(keys_path)
    exact_members(keys, ["format", "keys"], keys_path)
    if keys["format"] not in KEYS_FORMATS or not isinstance(keys["keys"], list) or not keys["keys"]:
        raise Refused(f"{keys_path}: not a {' or '.join(KEYS_FORMATS)} file with at least one key")
    statuses = STATUSES[keys["format"]]
    entries = {}
    for index, entry in enumerate(keys["keys"]):
        where = f"{keys_path}: keys[{index}]"
        if not isinstance(entry, dict):
            raise Refused(f"{where}: not an object")
        status = entry.get("status")
        if status not in statuses:
            raise Refused(f"{where}: status must be one of {', '.join(statuses)} in {keys['format']}")
        exact_members(entry, KEY_MEMBERS + (["signed_sha256"] if status == "retired" else []), where)
        if entry["algorithm"] != "ML-DSA-87":
            raise Refused(f"{where}: algorithm must be ML-DSA-87")
        label = entry["label"]
        if not (isinstance(label, str) and 1 <= len(label) <= 200
                and all(" " <= c <= "~" and c not in "\"\\" for c in label)):
            raise Refused(f"{where}: label is not 1 to 200 printable ASCII characters without quote or backslash")
        raw = b64(entry["public_key"], PUBLIC_KEY_BYTES, f"{where}: public_key")
        if hashlib.sha256(raw).hexdigest() != hex64(entry["key_sha256"], f"{where}: key_sha256"):
            raise Refused(f"{where}: key_sha256 is not the SHA-256 of public_key")
        if status == "retired":
            signed = entry["signed_sha256"]
            if not (isinstance(signed, list) and signed):
                raise Refused(f"{where}: signed_sha256 is not a list of at least one SHA-256")
            for n, value in enumerate(signed):
                hex64(value, f"{where}: signed_sha256[{n}]")
            if len(signed) != len(set(signed)):
                raise Refused(f"{where}: signed_sha256 names a digest list twice")
        if entry["key_sha256"] in entries:
            raise Refused(f"{keys_path}: the key {entry['key_sha256']} is listed twice")
        entries[entry["key_sha256"]] = (entry, raw)
    return entries


def verify(mldsa, raw, signature, signed, what):
    key = mldsa.VerificationKey(raw, parameters=mldsa.ParameterSet.ML_DSA_87)
    try:
        key.verify(signature, signed, context=b"")
    except mldsa.VerificationError:
        raise Refused(f"the ML-DSA-87 signature does not verify over {what}") from None


def check_sums(mldsa, entries, sums_path, sig_path, expect_key, allow_test, release_key):
    signed = pathlib.Path(sums_path).read_bytes()
    signed_sha256 = hashlib.sha256(signed).hexdigest()
    name = pathlib.Path(sums_path).name
    if name not in DIGEST_LISTS:
        raise Refused(f"{sums_path}: a digest list is named {' or '.join(DIGEST_LISTS)}")
    key_sha256, signature = read_signature(sig_path, sums_path, signed, SIG_FORMAT)
    digest_list(signed, name, sums_path)
    if key_sha256 not in entries:
        raise Refused(f"the key file lists no key {key_sha256} (the key the signature names)")
    entry, raw = entries[key_sha256]
    status = entry["status"]
    if status == "test" and not allow_test:
        raise Refused(f"the signing key {key_sha256} is a test key ({entry['label']}); a release is never signed by one")
    if status == "standby":
        raise Refused(f"the signing key {key_sha256} has the status standby ({entry['label']}); it signs a release "
                      f"only once a key file lists it with the status release")
    if status == "retired" and signed_sha256 not in entry["signed_sha256"]:
        raise Refused(f"the signing key {key_sha256} is retired ({entry['label']}) and did not sign this digest list "
                      f"(SHA-256 {signed_sha256}) before it was retired; a retired key signs no new release")
    if expect_key is not None and key_sha256 != expect_key:
        raise Refused(f"the signing key is {key_sha256}, not the expected {expect_key}")
    if release_key is not None:
        if key_sha256 != release_key:
            raise Refused(f"the signing key is {key_sha256}, not the release key {release_key}")
        if status != "release":
            raise Refused(f"the release key {release_key} has the status {status} in the key file, not release")
        others = sorted(k for k, (e, _) in entries.items() if e["status"] in ("release", "test") and k != release_key)
        if others:
            raise Refused(f"the key file lists another release or test key beside the release key {release_key}: "
                          f"{', '.join(others)}")
    verify(mldsa, raw, signature, signed, f"{sums_path} (SHA-256 {signed_sha256})")
    return f"PASS: {sums_path} (SHA-256 {signed_sha256}) is signed with ML-DSA-87 by key {key_sha256} " \
           f"({status}: {entry['label']})", key_sha256


def check_transition(mldsa, entries, statement_path, sig_path, expect_key, expect_retired, allow_test, release_key):
    signed = pathlib.Path(statement_path).read_bytes()
    statement = read_json(statement_path)
    exact_members(statement, ["format", "algorithm", "retired_key_sha256", "new_key_sha256", "date"], statement_path)
    if statement["format"] != TRANSITION_FORMAT or statement["algorithm"] != "ML-DSA-87":
        raise Refused(f"{statement_path}: not a {TRANSITION_FORMAT} statement about ML-DSA-87 keys")
    retired = hex64(statement["retired_key_sha256"], f"{statement_path}: retired_key_sha256")
    new = hex64(statement["new_key_sha256"], f"{statement_path}: new_key_sha256")
    if retired == new:
        raise Refused(f"{statement_path}: the retired key and the new key are the same key")
    date = statement["date"]
    try:
        if not (isinstance(date, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date)):
            raise ValueError(date)
        datetime.date.fromisoformat(date)
    except ValueError:
        raise Refused(f"{statement_path}: date is not a calendar date YYYY-MM-DD") from None
    key_sha256, signature = read_signature(sig_path, statement_path, signed, TRANSITION_SIG_FORMAT)
    if key_sha256 != retired:
        raise Refused(f"{sig_path}: the statement is signed by {key_sha256}, not by the retired key {retired} it names")
    # a v1 key file has no status retired, so it never lists the signer as retired
    if retired not in entries or entries[retired][0]["status"] != "retired":
        raise Refused(f"the key file does not list the statement's signer {retired} with the status retired")
    new_statuses = ("release", "test") if allow_test else ("release",)
    if new not in entries or entries[new][0]["status"] not in new_statuses:
        raise Refused(f"the key file does not list the statement's new key {new} with the status release")
    if expect_retired is not None and retired != expect_retired:
        raise Refused(f"the statement is signed by {retired}, not the expected retired key {expect_retired}")
    if expect_key is not None and new != expect_key:
        raise Refused(f"the statement names the new key {new}, not the expected {expect_key}")
    if release_key is not None and new != release_key:
        raise Refused(f"the statement names the new key {new}, not the release key {release_key}")
    verify(mldsa, entries[retired][1], signature, signed, f"{statement_path}")
    return f"PASS: {statement_path} is signed with ML-DSA-87 by the retired key {retired}; it names the new release " \
           f"key {new} ({date})", new


def check_tag(mldsa, entries, statement_path, sig_path, tag, repository, expect_key, allow_test, release_key,
              expect_objects=None):
    signed = pathlib.Path(statement_path).read_bytes()
    statement = read_json(statement_path)
    exact_members(statement, TAG_MEMBERS, statement_path)
    if statement["format"] != TAG_FORMAT:
        raise Refused(f"{statement_path}: not a {TAG_FORMAT} statement")
    for name, size in (("tag_object", 40), ("tag_object_sha384", 96), ("commit", 40), ("tree", 40),
                       ("tree_sha384", 96)):
        hexn(statement[name], size, f"{statement_path}: {name}")
    if statement["tag"] != tag:
        raise Refused(f"{statement_path}: names the tag {statement['tag']!r}, not {tag!r}")
    expected = tag_statement(repository, tag)
    if signed != expected:
        have = json.loads(expected)
        differ = sorted(name for name in TAG_MEMBERS if statement[name] != have[name])
        raise Refused(f"{statement_path}: does not describe the tag {tag} of {repository} (it differs in "
                      f"{', '.join(differ) or 'its bytes'})")
    for name, value in (expect_objects or {}).items():
        if value is not None and statement[name] != value:
            raise Refused(f"{statement_path}: names the {name.replace('_', ' ')} {statement[name]}, not the expected "
                          f"{value} (the object resolved before the checks)")
    key_sha256, signature = read_signature(sig_path, statement_path, signed, TAG_SIG_FORMAT)
    if key_sha256 not in entries:
        raise Refused(f"the key file lists no key {key_sha256} (the key the tag's signature names)")
    entry, raw = entries[key_sha256]
    status = entry["status"]
    if status == "test" and not allow_test:
        raise Refused(f"the tag's signing key {key_sha256} is a test key ({entry['label']}); a release is never signed "
                      f"by one")
    if status in ("standby", "retired"):
        raise Refused(f"the tag's signing key {key_sha256} has the status {status} ({entry['label']}); a release tag "
                      f"is signed by the release key")
    if expect_key is not None and key_sha256 != expect_key:
        raise Refused(f"the tag's signing key is {key_sha256}, not the expected {expect_key}")
    if release_key is not None:
        if key_sha256 != release_key:
            raise Refused(f"the tag's signing key is {key_sha256}, not the release key {release_key}")
        if status != "release":
            raise Refused(f"the release key {release_key} has the status {status} in the key file, not release")
        others = sorted(k for k, (e, _) in entries.items() if e["status"] in ("release", "test") and k != release_key)
        if others:
            raise Refused(f"the key file lists another release or test key beside the release key {release_key}: "
                          f"{', '.join(others)}")
    verify(mldsa, raw, signature, signed, f"{statement_path} (the tag {tag})")
    return f"PASS: {statement_path} (the tag {tag}, tag object {statement['tag_object']}, commit " \
           f"{statement['commit']}, tree {statement['tree']}) is signed with ML-DSA-87 by key {key_sha256} " \
           f"({status}: {entry['label']})", key_sha256


def check_revocation(mldsa, entries, statement_path, sig_path, expect_standby, allow_test):
    signed = pathlib.Path(statement_path).read_bytes()
    statement = read_json(statement_path)
    exact_members(statement, ["format", "algorithm", "revoked_key_sha256", "standby_key_sha256", "date"],
                  statement_path)
    if statement["format"] != REVOCATION_FORMAT or statement["algorithm"] != "ML-DSA-87":
        raise Refused(f"{statement_path}: not a {REVOCATION_FORMAT} statement about ML-DSA-87 keys")
    revoked = hex64(statement["revoked_key_sha256"], f"{statement_path}: revoked_key_sha256")
    standby = hex64(statement["standby_key_sha256"], f"{statement_path}: standby_key_sha256")
    if revoked == standby:
        raise Refused(f"{statement_path}: the revoked key and the standby key are the same key")
    date = calendar_date(statement["date"], statement_path)
    key_sha256, signature = read_signature(sig_path, statement_path, signed, REVOCATION_SIG_FORMAT)
    if key_sha256 != standby:
        raise Refused(f"{sig_path}: the statement is signed by {key_sha256}, not by the standby key {standby} it names")
    if standby not in entries or entries[standby][0]["status"] != "standby":
        raise Refused(f"the key file does not list the statement's signer {standby} with the status standby")
    revoked_statuses = ("release", "test") if allow_test else ("release",)
    if revoked not in entries or entries[revoked][0]["status"] not in revoked_statuses:
        raise Refused(f"the key file does not list the revoked key {revoked} with the status release")
    if expect_standby is not None and standby != expect_standby:
        raise Refused(f"the statement is signed by {standby}, not the expected standby key {expect_standby}")
    verify(mldsa, entries[standby][1], signature, signed, f"{statement_path}")
    return f"PASS: {statement_path} is signed with ML-DSA-87 by the standby key {standby}; it revokes the release " \
           f"key {revoked} ({date})", revoked


def check(keys_path, mldsa_path, sums_path=None, sig_path=None, transition_path=None, transition_sig_path=None,
          expect_key=None, allow_test=False, release_key=None, expect_retired=None, tag_path=None, tag_sig_path=None,
          tag=None, repository=".", revocation_path=None, revocation_sig_path=None, expect_standby=None,
          expect_objects=None):
    mldsa = load_mldsa(mldsa_path)
    entries = read_keys(keys_path)
    lines = []
    signers = []  # (what, key): each must be the transition statement's new key, and none the revoked key
    if tag_path is not None:  # the tag first
        line, signer = check_tag(mldsa, entries, tag_path, tag_sig_path, tag, repository, expect_key, allow_test,
                                 release_key, expect_objects)
        lines.append(line)
        signers.append((f"{tag_path}", signer))
    if sums_path is not None:
        line, signer = check_sums(mldsa, entries, sums_path, sig_path, expect_key, allow_test, release_key)
        lines.append(line)
        signers.append((f"{sums_path}", signer))
    if transition_path is not None:
        line, new = check_transition(mldsa, entries, transition_path, transition_sig_path, expect_key, expect_retired,
                                     allow_test, release_key)
        # the statement is what ties a tag or a digest list to the key trusted before: their signer must be its new key
        for what, signer in signers:
            if signer != new:
                raise Refused(f"{what} is signed by {signer}, not by the new key {new} that the transition statement "
                              f"names")
        lines.append(line)
        signers.append((f"{transition_path} (its new key)", new))
    elif release_key is not None and any(e["status"] == "retired" for e, _ in entries.values()):
        raise Refused(f"{keys_path}: lists a retired key, and no transition statement is given (--transition): a "
                      f"retired key's signed statement must name the release key {release_key}")
    if revocation_path is not None:
        line, revoked = check_revocation(mldsa, entries, revocation_path, revocation_sig_path, expect_standby,
                                         allow_test)
        for what, signer in signers:
            if signer == revoked:
                raise Refused(f"{what}: its key {revoked} is revoked by {revocation_path}")
        lines.append(line)
    return "\n".join(lines)


class Once(argparse.Action):
    """An option that may be given once: a second value is a usage error, never a silent replacement."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} is given more than once")
        setattr(namespace, self.dest, values)


def main(argv):
    parser = argparse.ArgumentParser(description="Check the ML-DSA-87 signatures on a release's tag and digest lists, "
                                                 "and on its key transition and revocation statements.",
                                     allow_abbrev=False)
    for name in ("--sums", "--signature", "--keys", "--transition", "--transition-signature", "--tag-statement",
                 "--tag-signature", "--tag", "--repository", "--revocation", "--revocation-signature",
                 "--expect-tag-object", "--expect-commit", "--expect-tree"):
        parser.add_argument(name, action=Once)
    parser.add_argument("--mldsa", action=Once, help="the vendored mldsa.py (mldsa-py 1.0.1)")
    parser.add_argument("--expect-key", action=Once,
                        help="the SHA-256 of the release key's raw public key, obtained another way")
    parser.add_argument("--expect-retired-key", action=Once,
                        help="the SHA-256 of the retired key that signs the transition statement, obtained another way")
    parser.add_argument("--expect-standby-key", action=Once,
                        help="the SHA-256 of the standby key that signs the revocation statement, obtained another way")
    parser.add_argument("--allow-test-keys", action="store_true")
    parser.add_argument("--release-key", action=Once,
                        help="the release key's SHA-256, held outside the repository (the workflow's)")
    for arg in argv:  # one form, as in verify-release-sums.mjs: the value is the next argument
        if arg.startswith("--") and "=" in arg:
            parser.error(f"{arg.split('=', 1)[0]}: give the value as the next argument, not after '='")
    args = parser.parse_args(argv)
    if args.keys is None or args.mldsa is None:
        parser.error("--keys and --mldsa are required")
    for first, second in (("sums", "signature"), ("transition", "transition_signature"),
                          ("tag_statement", "tag_signature"), ("revocation", "revocation_signature")):
        if (getattr(args, first) is None) != (getattr(args, second) is None):
            parser.error(f"--{first.replace('_', '-')} and --{second.replace('_', '-')} are given together")
    if (args.tag_statement is None) != (args.tag is None):
        parser.error("--tag-statement and --tag are given together")
    if args.repository is not None and args.tag is None:
        parser.error("--repository needs --tag")
    for name in ("expect_tag_object", "expect_commit", "expect_tree"):
        value = getattr(args, name)
        option = "--" + name.replace("_", "-")
        if value is not None and args.tag_statement is None:
            parser.error(f"{option} needs --tag-statement, --tag-signature and --tag")
        if value is not None and not re.fullmatch(r"[0-9a-f]{40}", value):
            parser.error(f"{option}: not 40 lower-case hex digits")
    if args.sums is None and args.transition is None and args.tag_statement is None and args.revocation is None:
        parser.error("give --tag-statement, --sums, --transition or --revocation, each with its signature")
    for name, value in (("--expect-key", args.expect_key), ("--release-key", args.release_key),
                        ("--expect-retired-key", args.expect_retired_key),
                        ("--expect-standby-key", args.expect_standby_key)):
        if value is not None:
            try:
                hex64(value, name)
            except Refused as error:
                parser.error(str(error))
    if args.release_key is not None:
        if args.expect_key is not None or args.expect_retired_key is not None or args.allow_test_keys \
                or args.expect_standby_key is not None or args.revocation is not None:
            parser.error("--release-key is never given beside --expect-key, --expect-retired-key, "
                         "--expect-standby-key, --allow-test-keys or --revocation")
        if args.sums is None and args.tag_statement is None:
            parser.error("--release-key needs --tag-statement or --sums, each with its signature")
    if args.expect_retired_key is not None and args.transition is None:
        parser.error("--expect-retired-key needs --transition and --transition-signature")
    if args.expect_standby_key is not None and args.revocation is None:
        parser.error("--expect-standby-key needs --revocation and --revocation-signature")
    try:
        print(check(args.keys, args.mldsa, args.sums, args.signature, args.transition, args.transition_signature,
                    args.expect_key, args.allow_test_keys, args.release_key, args.expect_retired_key,
                    args.tag_statement, args.tag_signature, args.tag, args.repository or ".", args.revocation,
                    args.revocation_signature, args.expect_standby_key,
                    {"tag_object": args.expect_tag_object, "commit": args.expect_commit, "tree": args.expect_tree}))
    except (Refused, OSError) as error:
        print(f"FAIL: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
