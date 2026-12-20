#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Build the conformance corpus: every input file under cases/ and the expected-verdict table cases.json.

    python3 -I tools/build.py --noble-dir DIR [--check]

Every key is SYNTHETIC: derived from a fixed public seed text, so its private half is public and anything it signs
proves nothing outside this corpus. Ed25519 keys are made with the `cryptography` package; ML-DSA-87 keys and
signatures by tools/mldsa87-sign.mjs (node and @noble/post-quantum, given by --noble-dir). Both are deterministic, so
a second build writes the same bytes (--check compares, exit 1 on any difference). Running the corpus needs neither.

The table: one row per case, {id, class, surface, inputs, flags, expect: {answer, code}, note}. `answer` is pass,
refuse or usage; `code` is the shared refusal name (DESIGN.md), or null. A surface names the interface a case is run
through: receipt (verify_receipt), lab (lab-verify), offline (verify_offline), chain (verify_chain), record (a
library's record check: the TypeScript verifyRecord and the Python gate's record path), kit (a kit script).
"""
import base64
import hashlib
import json
import os
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CASES = os.path.join(ROOT, "cases")
SEED = "requisition-conformance-corpus/v1:"

# ------------------------------------------------------------------------------------------- keys

# The names of the keys the corpus's key files may hold: each key is derived from SEED and its name (ed_key, mldsa_seed),
# so its private half is public. tools/check_lab_keys.py reads every lab-keys*.json under cases/ against these.
LAB_KEY_NAMES = {"ed25519": ("lab-dev-ed25519",), "mldsa87": ("lab-dev-mldsa87",)}


def ed_key(name):
    private = Ed25519PrivateKey.from_private_bytes(hashlib.sha256((SEED + name).encode()).digest())
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private, public


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def fingerprint(raw):
    return hashlib.sha256(raw).hexdigest()


MLDSA_REQUESTS = []


def mldsa_seed(name):
    return hashlib.sha256((SEED + "mldsa87:" + name).encode()).hexdigest()


class Mldsa:
    """Collects ML-DSA-87 signing requests; resolve() runs the node helper once."""

    def __init__(self, noble_dir):
        self.noble_dir = noble_dir
        self.requests, self.answers = [], None

    def ask(self, name, message, context=None):
        request = {"seed": mldsa_seed(name), "message": None if message is None else b64(message)}
        if context is not None:
            request["context"] = b64(context)
        self.requests.append(request)
        return len(self.requests) - 1

    def resolve(self):
        helper = os.path.join(HERE, "mldsa87-sign.mjs")
        done = subprocess.run(["node", helper, self.noble_dir], input=json.dumps(self.requests).encode(),
                              capture_output=True, check=True)
        self.answers = json.loads(done.stdout)

    def public(self, index):
        return base64.b64decode(self.answers[index]["public_key"])

    def signature(self, index):
        return base64.b64decode(self.answers[index]["signature"])


# ECDSA P-384 (the optional line of a record of version 1): the order of the group, for a secret scalar in [1, n - 1]
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973


def p384_secret(name):
    return "%096x" % (int(hashlib.sha384((SEED + "p384:" + name).encode()).hexdigest(), 16) % (P384_N - 1) + 1)


class P384:
    """Collects ECDSA P-384 signing requests; resolve() runs the node helper once (deterministic, RFC 6979)."""

    def __init__(self, noble_dir):
        self.noble_dir = noble_dir
        self.requests, self.answers = [], None

    def ask(self, name, message, form="compact", digest="sha384"):
        self.requests.append({"secret": p384_secret(name), "message": None if message is None else b64(message),
                              "format": form, "digest": digest})
        return len(self.requests) - 1

    def resolve(self):
        helper = os.path.join(HERE, "p384-sign.mjs")
        done = subprocess.run(["node", helper, self.noble_dir], input=json.dumps(self.requests).encode(),
                              capture_output=True, check=True)
        self.answers = json.loads(done.stdout)

    def public(self, index, compressed=False):
        return base64.b64decode(self.answers[index]["public_key_compressed" if compressed else "public_key"])

    def signature(self, index):
        return base64.b64decode(self.answers[index]["signature"])


# ------------------------------------------------------------------------------------------- records

ACT_TYPE = "payments.refund_send"
ARGS = {"agent": "conformance-agent", "session": "conformance-session-1", "tool": "payments.refund_send",
        "args": {"account": "acct-0001", "amount_minor": 1250, "currency": "USD", "reason": "duplicate charge"}}
OCCURRED = "2026-11-20T12:00:00Z"
DEV_ED = "requisition_lab_dev_ed25519_v0"
DEV_ML = "requisition_lab_dev_mldsa87_v0"
SCOPE = "requisition-lab:account:conformance-account-1"


def canonical_v3(value):
    """The canonical v3 bytes for the ASCII-only values of this corpus: members ordered, no white space."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def act_hash(act_type, args):
    return hashlib.sha384(canonical_v3(dict(args, act_type=act_type))).hexdigest()


def display_digest(args):
    return hashlib.sha256(canonical_v3(args)).hexdigest()


def metadata(key_id, cosign="absent", extra=None, act_type=ACT_TYPE, args=None, hands="one-person"):
    args = ARGS if args is None else args
    md = {"act_hash": act_hash(act_type, args), "act_hash_alg": "sha384+canonical_payload.v3", "act_type": act_type,
          "decided_at": OCCURRED, "display_projection_digest": display_digest(args),
          "exec_not_after": "2026-11-20T12:01:00Z", "hands": hands, "key_id": key_id, "n6_profile": "not_followed",
          "nonce": "00" * 32, "not_after": "2026-11-20T12:02:00Z", "principal": "conformance-principal",
          "profile": "lab", "signer": "dev", "statement_id": "11" * 32, "verdict": "allow"}
    if cosign == "signed":
        md["cosign"] = {"algorithm": "mldsa87", "key_id": DEV_ML, "status": "signed"}
    elif cosign in ("seat_absent", "signed_bytes_over_bound"):
        md["cosign"] = {"algorithm": "mldsa87", "key_id": DEV_ML, "status": cosign}
    if extra:
        md.update(extra)
    return md


def signed_object(md, sequence=1, previous=None, occurred=OCCURRED):
    return {"chain_scope": SCOPE, "metadata": md, "occurred_at": occurred, "payload_hash": None,
            "previous_hash": previous, "receipt_type": "requisition.lab.decision.v0",
            "schema_version": "agent_receipt.v1", "sequence": sequence, "status": "recorded",
            "subject_id": "conformance-subject-1", "subject_type": "requisition.lab.nonce_claim"}


def text_of(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def envelope(payload_text, signature, key_id):
    return {"key_id": key_id, "receipt_hash": hashlib.sha256(payload_text.encode("utf-8")).hexdigest(),
            "signature": b64(signature), "signed_payload": payload_text}


def ed_sign(name, text):
    private, _ = ed_key(name)
    return private.sign(text.encode("utf-8") if isinstance(text, str) else text)


def key_entry(key_id, algorithm, raw, signer="dev", status="active", valid_from="2026-11-01T00:00:00Z",
              valid_to=None, **extra):
    entry = {"algorithm": algorithm, "key_id": key_id, "profile": "lab", "public_key": b64(raw),
             "public_key_fingerprint": fingerprint(raw), "signer": signer, "status": status,
             "status_changed_at": valid_from, "valid_from": valid_from, "valid_to": valid_to}
    entry.update(extra)
    return entry


# ------------------------------------------------------------------------------------------- non-canonical base64


def noncanonical_spellings(raw):
    """Every other spelling of `raw` in padded base64 that a decoder which ignores the unused low bits of the last
    character reads to the same bytes: the canonical text with its unused bits set in each other way."""
    text = b64(raw)
    pad = text.count("=")
    unused = {0: 0, 1: 2, 2: 4}[pad]
    if unused == 0:
        return []
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    position = len(text) - pad - 1
    value = alphabet.index(text[position])
    return [text[:position] + alphabet[value | bits] + text[position + 1:] for bits in range(1, 1 << unused)]


# ------------------------------------------------------------------------------------------- the log


def lh(data):
    return hashlib.sha256(b"\x00" + data).digest()


def node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def leaf_bytes(env, cosignature_raw=b""):
    payload = env["signed_payload"].encode("utf-8")
    signature = base64.b64decode(env["signature"])
    return (b"requisition.lab.log.leaf.v1\n" + len(payload).to_bytes(4, "big") + payload
            + len(signature).to_bytes(2, "big") + signature + len(cosignature_raw).to_bytes(2, "big") + cosignature_raw)


def key_id4(name, key_type, public):
    return hashlib.sha256(name.encode() + b"\n" + key_type + public).digest()[:4]


def vkey(name, key_type, public):
    return "%s+%s+%s" % (name, key_id4(name, key_type, public).hex(), b64(key_type + public))


ORIGIN = "log.conformance.invalid"
WITNESSES = {"w1": "witness-1.conformance.invalid", "w2": "witness-2.conformance.invalid",
             "w3": "witness-3.conformance.invalid"}


def checkpoint_set(env):
    """A tree of size 3 whose leaf 0 is the record: (note text, inclusion proof, root)."""
    l0 = lh(leaf_bytes(env))
    l1, l2 = lh(b"conformance dummy leaf 1"), lh(b"conformance dummy leaf 2")
    root = node(node(l0, l1), l2)
    text = "%s\n3\n%s\n" % (ORIGIN, b64(root))
    proof = {"leaf_index": 0, "tree_size": 3, "proof": [b64(l1), b64(l2)], "hash": "sha256"}
    return text, proof, root


def log_line(text):
    _, public = ed_key("log-1")
    return "— %s %s\n" % (ORIGIN, b64(key_id4(ORIGIN, b"\x01", public) + ed_sign("log-1", text)))


def cosig_line(text, witness, label_name=None, label_key=None, time=1763640000, key_name=None):
    """A witness's cosignature line; label_name/label_key re-label the same signature bytes under another vkey;
    key_name signs with another synthetic key (the log's, for one case)."""
    name = WITNESSES.get(witness, witness)
    key_name = key_name or "witness-" + witness
    _, public = ed_key(key_name)
    message = ("cosignature/v1\ntime %d\n" % time).encode() + text.encode()
    sig = ed_sign(key_name, message)
    line_name = label_name or name
    kid = key_id4(line_name, b"\x04", label_key or public)
    return "— %s %s\n" % (line_name, b64(kid + time.to_bytes(8, "big") + sig))


def witness_vkey(witness, name=None):
    _, public = ed_key("witness-" + witness)
    return vkey(name or WITNESSES[witness], b"\x04", public)


def log_key_digest():
    """What a held-state file names of the log key that signed: the SHA-384 (hex) of its public key."""
    return hashlib.sha384(ed_key("log-1")[1]).hexdigest()


def log_vkey():
    _, public = ed_key("log-1")
    return vkey(ORIGIN, b"\x01", public)


# ------------------------------------------------------------------------------------------- the build


class Corpus:
    def __init__(self):
        self.rows, self.files = [], {}

    def file(self, case, name, content):
        path = "cases/%s/%s" % (case, name)
        data = content if isinstance(content, bytes) else (
            content.encode("utf-8") if isinstance(content, str) else (json.dumps(content, indent=1, sort_keys=True,
                                                                                 ensure_ascii=True) + "\n").encode())
        self.files[path] = data
        return name

    def case(self, case, klass, surface, expect, code=None, inputs=None, flags=(), note="", **more):
        row = {"id": case, "class": klass, "surface": surface, "inputs": inputs or {}, "flags": list(flags),
               "expect": {"answer": expect, "code": code}, "note": note}
        row.update(more)
        self.rows.append(row)


def json_text(value):
    return json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def build(noble_dir):
    c = Corpus()
    ml = Mldsa(noble_dir)
    _, ed_pub = ed_key("lab-dev-ed25519")
    ml_pub_ix = ml.ask("lab-dev-mldsa87", None)

    # ---- base Ed25519 lab record (with and without a co-signature member) and its ML-DSA-87 twin ----
    def ed_record(cosign="absent", extra=None, md_args=None, hands="one-person", occurred=OCCURRED, raw_text=None,
                  act_type=ACT_TYPE):
        md = metadata(DEV_ED, cosign, extra, act_type=act_type, args=md_args, hands=hands)
        text = raw_text if raw_text is not None else text_of(signed_object(md, occurred=occurred))
        return envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED), text

    pending = []  # (callback) run after ML-DSA signatures exist

    def ml_record_later(extra=None, raw_text=None, done=None):
        md = metadata(DEV_ML, "absent", extra)
        text = raw_text if raw_text is not None else text_of(signed_object(md))
        index = ml.ask("lab-dev-mldsa87", text.encode("utf-8"))
        pending.append(lambda: done(envelope(text, ml.signature(index), DEV_ML), text))

    def cosig_later(text, done):
        index = ml.ask("lab-dev-mldsa87", text.encode("utf-8"))
        pending.append(lambda: done(ml.signature(index)))

    def keys_file(*entries):
        return {"entries": list(entries)}

    ed_entry = lambda **kw: key_entry(DEV_ED, "ed25519", ed_pub, **kw)

    # =================================================================== C7: one spelling of a signature
    base_env, base_text = ed_record()
    for n, spelling in enumerate(noncanonical_spellings(base64.b64decode(base_env["signature"])), 1):
        case = "c7-receipt-signature-bits-%02d" % n
        env = dict(base_env, signature=spelling)
        c.file(case, "record.json", env)
        c.file(case, "keys.json", keys_file(ed_entry()))
        c.case(case, "C7", "receipt", "refuse", "signature_malformed",
               {"receipt": "record.json", "registry": "keys.json"},
               note="the record's Ed25519 signature in a non-canonical base64 spelling (unused bits set)")
        c.case(case + "-lab", "C7", "lab", "refuse", "signature_malformed",
               {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)},
               files_of=case, note="as above, through lab-verify")
        c.case(case + "-offline", "C7", "offline", "refuse", "signature_malformed",
               {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
               flags=["--allow-classical-only"], files_of=case, note="as above, through verify_offline")
        c.case(case + "-record", "C7", "record", "refuse", "signature_malformed",
               {"record": "record.json", "keys": "keys.json"}, options={"allowClassicalOnly": True}, files_of=case,
               note="as above, through a library's record check")
    for n, spelling in enumerate(noncanonical_spellings(ed_pub), 1):
        case = "c7-registry-public-key-bits-%02d" % n
        entry = ed_entry()
        entry["public_key"] = spelling
        c.file(case, "record.json", base_env)
        c.file(case, "keys.json", keys_file(entry))
        c.case(case, "C7", "receipt", "refuse", "key_fingerprint_mismatch",
               {"receipt": "record.json", "registry": "keys.json"},
               note="the key file's Ed25519 public_key in a non-canonical base64 spelling: it has no bytes")
        c.case(case + "-offline", "C7", "offline", "refuse", "key_fingerprint_mismatch",
               {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
               flags=["--allow-classical-only"], files_of=case)
        c.case(case + "-record", "C7", "record", "refuse", "key_fingerprint_mismatch",
               {"record": "record.json", "keys": "keys.json"}, options={"allowClassicalOnly": True}, files_of=case)
        c.case(case + "-chain", "C7", "chain", "refuse", "key_fingerprint_mismatch",
               {"export": "@export:record.json", "registry": "keys.json"}, flags=["--allow-classical-only"],
               files_of=case)
    # the canonical spelling: controls
    c.file("c7-control-canonical", "record.json", base_env)
    c.file("c7-control-canonical", "keys.json", keys_file(ed_entry()))
    for surface, inputs, flags in (
            ("receipt", {"receipt": "record.json", "registry": "keys.json"}, []),
            ("lab", {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)}, []),
            ("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
             ["--allow-classical-only"]),
            ("record", {"record": "record.json", "keys": "keys.json"}, []),
            ("chain", {"export": "@export:record.json", "registry": "keys.json"}, ["--allow-classical-only"])):
        c.case("c7-control-canonical-" + surface, "C7", surface, "pass", None, inputs, flags,
               files_of="c7-control-canonical", options={"allowClassicalOnly": True},
               note="control: the canonical spelling passes")

    # ML-DSA-87 co-signature in non-canonical spellings
    cos_env, cos_text = ed_record(cosign="signed")

    def with_cosig(signature):
        canonical = b64(signature)
        cos = {"key_id": DEV_ML, "receipt_hash": cos_env["receipt_hash"], "signature": canonical,
               "signed_payload": cos_text}
        ml_entry = key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))
        kf = keys_file(ed_entry(), ml_entry)
        c.file("c4-control-cosigned", "record.json", {"cosignature": cos, "decision": cos_env})
        c.file("c4-control-cosigned", "keys.json", kf)
        c.file("c4-control-cosigned", "export.json", {"records": [{"record": cos_env, "cosignature": cos}]})
        for surface, inputs in (("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                              "act_type": ACT_TYPE}),
                                ("record", {"record": "record.json", "keys": "keys.json"}),
                                ("chain", {"export": "export.json", "registry": "keys.json"})):
            for flags in ([], ["--require-pq"]):
                c.case("c4-control-cosigned-%s%s" % (surface, "-require-pq" if flags else ""), "C4", surface, "pass",
                       None, inputs, flags, files_of="c4-control-cosigned",
                       options={"requirePq": True} if flags else {},
                       note="control: Ed25519 record with a valid ML-DSA-87 co-signature over the same bytes")
        for n, spelling in enumerate(noncanonical_spellings(signature), 1):
            case = "c7-cosignature-bits-%02d" % n
            bad = dict(cos, signature=spelling)
            c.file(case, "record.json", {"cosignature": bad, "decision": cos_env})
            c.file(case, "keys.json", kf)
            c.file(case, "export.json", {"records": [{"record": cos_env, "cosignature": bad}]})
            for surface, inputs in (("offline", {"record": "record.json", "registry": "keys.json",
                                                 "arguments": "@args", "act_type": ACT_TYPE}),
                                    ("record", {"record": "record.json", "keys": "keys.json"}),
                                    ("chain", {"export": "export.json", "registry": "keys.json"})):
                c.case("%s-%s" % (case, surface), "C7", surface, "refuse", "cosignature_malformed", inputs,
                       ["--require-pq"], files_of=case, options={"requirePq": True},
                       note="the ML-DSA-87 co-signature in a non-canonical base64 spelling (unused bits set)")

    cosig_later(cos_text, with_cosig)

    # =================================================================== C4: the post-quantum expectation
    spellings = ["mldsa87", "ML-DSA-87", "mldsa-87", "MLDSA87", "ml-dsa-87"]
    signers = {"same": "dev", "other": "kms", "absent": None}
    statuses = {"active": ("active", None), "retired": ("retired", "2026-11-10T00:00:00Z"),
                "revoked": ("revoked", None)}
    windows = {"covers": "2026-11-01T00:00:00Z", "after": "2026-11-25T00:00:00Z"}

    def c4_matrix():
        ml_raw = ml.public(ml_pub_ix)
        for cosign in ("absent", "seat_absent"):
            env, _ = ed_record(cosign=cosign)
            for spelling in spellings:
                for sname, signer in signers.items():
                    for stname, (status, valid_to) in statuses.items():
                        for wname, valid_from in windows.items():
                            if status == "retired" and valid_from > valid_to:
                                continue
                            case = "c4-%s-%s-signer-%s-%s-window-%s" % (
                                cosign.replace("_", "-"), spelling, sname, stname, wname)
                            entry = key_entry(DEV_ML, spelling, ml_raw, signer="dev", status=status,
                                              valid_from=valid_from, valid_to=valid_to)
                            if signer is None:
                                del entry["signer"]
                            else:
                                entry["signer"] = signer
                            c.file(case, "record.json", env)
                            c.file(case, "keys.json", keys_file(ed_entry(), entry))
                            unknown = spelling != "mldsa87"
                            for surface, inputs in (
                                    ("offline", {"record": "record.json", "registry": "keys.json",
                                                 "arguments": "@args", "act_type": ACT_TYPE}),
                                    ("record", {"record": "record.json", "keys": "keys.json"}),
                                    ("chain", {"export": "@export:record.json", "registry": "keys.json"})):
                                for flags, opts in (([], {}), (["--allow-classical-only"], {"allowClassicalOnly": True})):
                                    if unknown:
                                        answer, code = "usage", "key_algorithm_unknown"
                                    elif flags:
                                        answer, code = "pass", None
                                    else:
                                        answer, code = "refuse", "pq_missing"
                                    c.case("%s-%s%s" % (case, surface, "-allow-classical" if flags else ""), "C4",
                                           surface, answer, code, inputs, flags, files_of=case, options=opts,
                                           note="Ed25519-only record (cosign %s); the key file also holds an ML-DSA "
                                                "entry: algorithm %r, signer %s, status %s, window %s the record's "
                                                "signed instant" % (cosign, spelling, sname, stname,
                                                                    "covering" if wname == "covers" else "starting after"))

    pending.append(c4_matrix)

    # the record's own key file with no ML-DSA entry: no expectation (control)
    env_plain, _ = ed_record()
    c.file("c4-control-no-mldsa-entry", "record.json", env_plain)
    c.file("c4-control-no-mldsa-entry", "keys.json", keys_file(ed_entry()))
    for surface, inputs in (("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                          "act_type": ACT_TYPE}),
                            ("record", {"record": "record.json", "keys": "keys.json"}),
                            ("chain", {"export": "@export:record.json", "registry": "keys.json"})):
        c.case("c4-control-no-mldsa-entry-" + surface, "C4", surface, "pass", None, inputs, [],
               files_of="c4-control-no-mldsa-entry", note="control: no ML-DSA entry pinned, no flag: Ed25519 alone passes")
        c.case("c4-require-pq-no-mldsa-entry-" + surface, "C4", surface, "refuse", "pq_missing", inputs,
               ["--require-pq"], files_of="c4-control-no-mldsa-entry", options={"requirePq": True},
               note="--require-pq and an Ed25519-only record")
    # no cosign member, --require-pq: a chain reader must not take the record for one that needs no ML-DSA-87
    # (covered by c4-require-pq-no-mldsa-entry-chain above: the record carries no cosign member)
    # a key entry with no fingerprint
    entry_nofp = ed_entry()
    del entry_nofp["public_key_fingerprint"]
    c.file("c4-key-entry-no-fingerprint", "record.json", env_plain)
    c.file("c4-key-entry-no-fingerprint", "keys.json", keys_file(entry_nofp))
    for surface, inputs in (("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                          "act_type": ACT_TYPE}),
                            ("record", {"record": "record.json", "keys": "keys.json"}),
                            ("chain", {"export": "@export:record.json", "registry": "keys.json"}),
                            ("receipt", {"receipt": "record.json", "registry": "keys.json"})):
        c.case("c4-key-entry-no-fingerprint-" + surface, "C4", surface, "refuse", "key_fingerprint_mismatch", inputs,
               [], files_of="c4-key-entry-no-fingerprint", note="the record's key entry carries no public_key_fingerprint")

    # =================================================================== C5 / C8: displayed fields, reading rule
    ed_env, ed_text = ed_record()
    signed = json.loads(ed_text)
    contradictions = {
        "chain_scope": "requisition-lab:account:conformance-account-9",
        "sequence": 2, "receipt_type": "requisition.lab.statement.v0", "subject_type": "other",
        "subject_id": "other", "status": "refused", "payload_hash": "00" * 32, "previous_hash": "00" * 32,
        "occurred_at": "2026-11-21T12:00:00Z", "metadata": dict(signed["metadata"], verdict="deny"),
        "schema_version": "agent_receipt.v2", "_note": "a note the signed bytes do not carry"}

    def displayed(env, text, path, name, value):
        case = "c5-%s-displayed-%s" % (path, name.strip("_").replace("_", "-"))
        shown = dict(env)
        shown[name] = value
        if name == "_note":
            # the signed bytes carry a _note too, so the displayed one differs from a signed member (N-10.41)
            pass
        c.file(case, "record.json", shown)
        c.file(case, "keys.json", keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))))
        surfaces = [("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                 "act_type": ACT_TYPE}, ["--allow-classical-only"]),
                    ("record", {"record": "record.json", "keys": "keys.json"}, [])]
        if path == "ed25519":
            surfaces.append(("receipt", {"receipt": "record.json", "registry": "keys.json"}, []))
            surfaces.append(("lab", {"receipt": "record.json", "registry": "keys.json",
                                     "act_hash": act_hash(ACT_TYPE, ARGS)}, []))
        # the chain verifier reads the export's record as displayed, every member beside the envelope included
        c.file(case, "export.json", {"records": [{"record": shown}]})
        surfaces.append(("chain", {"export": "export.json", "registry": "keys.json"}, ["--allow-classical-only"]))
        for surface, inputs, flags in surfaces:
            if path == "mldsa87":
                flags = []
            expect = "refuse"
            code = "displayed_field_mismatch"
            if name == "_note" and json.loads(text).get("_note") is None:
                expect, code = "pass", None  # a displayed member the signed bytes do not carry is ignored
            c.case("%s-%s" % (case, surface), "C5", surface, expect, code, inputs, flags, files_of=case,
                   options={"allowClassicalOnly": True},
                   note="a displayed member %r beside the envelope differs from the signed member of that name "
                        "(%s record)" % (name, path))

    pending.append(lambda: [displayed(ed_env, ed_text, "ed25519", n, v) for n, v in contradictions.items()
                            if n != "_note"])

    # DISPLAY-EVERY-PATH by type: a displayed member equal in value and of another JSON type, or a displayed object
    # with one member the signed one lacks, is a contradiction on every surface (a reader that compares by value, so
    # 1.0 == 1 and true == 1, passes them). Each record file is written as raw text, so the number's spelling is kept.
    # Controls: the displayed metadata equal to the signed, its members reordered and one escaped, passes.
    typed_forms = (("float", "1.0"), ("exponent", "1e0"), ("true", "true"), ("string", '"1"'), ("negative-zero", "-0"),
                   ("fraction-exponent", "10e-1"))

    def typed_displayed(env, text, path):
        keys = keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix)))
        base = json.dumps(env, sort_keys=True)
        metadata = json.loads(text)["metadata"]
        forms = [("sequence-" + name, base[:-1] + ', "sequence": ' + raw + "}", "refuse",
                  "displayed sequence written %s beside a signed 1" % raw) for name, raw in typed_forms]
        forms.append(("metadata-plus-member", json.dumps(dict(env, metadata=dict(metadata, extra_claim="x")),
                                                         sort_keys=True), "refuse",
                      "displayed metadata equal to the signed one plus one member it lacks"))
        shown = json.dumps(dict(reversed(list(metadata.items())))).replace('"allow"', '"\\u0061llow"')
        assert shown != json.dumps(metadata)
        forms.append(("metadata-equal-control", base[:-1] + ', "metadata": ' + shown + "}", "pass",
                      "control: displayed metadata equal to the signed, members reordered and one escaped"))
        for form, record_text, expect, note in forms:
            # a control is named as one (c5-<path>-control-...), never c5-<path>-displayed-..., the refusals' prefix
            case = ("c5-%s-control-displayed-equal" % path if expect == "pass"
                    else "c5-%s-displayed-typed-%s" % (path, form))
            c.file(case, "record.json", record_text + "\n")
            c.file(case, "export.json", '{"records": [{"record": ' + record_text + "}]}\n")
            c.file(case, "keys.json", keys)
            classical = ["--allow-classical-only"] if path == "ed25519" else []
            surfaces = [("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                     "act_type": ACT_TYPE}, classical),
                        ("record", {"record": "record.json", "keys": "keys.json"}, []),
                        ("chain", {"export": "export.json", "registry": "keys.json"}, classical)]
            if path == "ed25519":
                surfaces.append(("receipt", {"receipt": "record.json", "registry": "keys.json"}, []))
            if path == "ed25519" or expect == "refuse":
                surfaces.append(("lab", {"receipt": "record.json", "registry": "keys.json",
                                         "act_hash": act_hash(ACT_TYPE, ARGS)}, []))
            for surface, inputs, flags in surfaces:
                c.case("%s-%s" % (case, surface), "C5", surface, expect,
                       "displayed_field_mismatch" if expect == "refuse" else None, inputs, flags, files_of=case,
                       options={"allowClassicalOnly": True} if path == "ed25519" else {},
                       note="%s (%s record)" % (note, path))

    pending.append(lambda: typed_displayed(ed_env, ed_text, "ed25519"))

    def ml_displayed(env, text):
        for name, value in contradictions.items():
            if name == "_note":
                continue
            displayed(env, text, "mldsa87", name, value)
        typed_displayed(env, text, "mldsa87")
        # the control: the same record with no displayed member passes
        c.file("c5-mldsa87-control", "record.json", env)
        c.file("c5-mldsa87-control", "keys.json", keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))))
        c.file("c5-mldsa87-control", "export.json", {"records": [{"record": env}]})
        for surface, inputs in (("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                              "act_type": ACT_TYPE}),
                                ("record", {"record": "record.json", "keys": "keys.json"}),
                                ("chain", {"export": "export.json", "registry": "keys.json"})):
            c.case("c5-mldsa87-control-" + surface, "C5", surface, "pass", None, inputs, [],
                   files_of="c5-mldsa87-control", note="control: an ML-DSA-87 record with no displayed member")

    ml_record_later(done=ml_displayed)

    # the reading rule over the signed bytes, on both key paths. Each form is put into the signed metadata as the raw
    # text of one member, so the signature (made over that text) is valid and only the reading decides.
    forms = {
        "duplicate-member": ('"x":1,"x":2', None),
        "negative-zero-exponent": ('"x":-0e5', None),
        "negative-zero-exponent-upper": ('"x":-0E5', None),
        "lone-high-surrogate": ('"x":"\\ud800"', None),
        "lone-low-surrogate": ('"x":"\\udc00"', None),
        "nan": ('"x":NaN', None),
        "infinity": ('"x":Infinity', None),
        "beyond-double": ('"x":1e400', None),
        "depth-65": ('"x":' + "[" * 63 + "]" * 63, None),
        "integer-1025-characters": ('"x":' + "9" * 1025, None),
    }

    def with_form(fragment):
        md = metadata(DEV_ED)
        text = text_of(signed_object(md))
        marker = '"act_hash":'
        return text.replace(marker, fragment + "," + marker, 1)

    for form, (fragment, _) in forms.items():
        text = with_form(fragment)
        case = "c8-signed-bytes-%s-ed25519" % form
        env = envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)
        c.file(case, "record.json", env)
        c.file(case, "keys.json", keys_file(ed_entry()))
        for surface, inputs, code in (
                ("receipt", {"receipt": "record.json", "registry": "keys.json"}, "signed_occurred_at_unreadable"),
                ("lab", {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)},
                 "signed_occurred_at_unreadable"),
                ("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                             "act_type": ACT_TYPE}, "signed_payload_unreadable"),
                ("record", {"record": "record.json", "keys": "keys.json"}, "signed_payload_unreadable"),
                ("chain", {"export": "@export:record.json", "registry": "keys.json"}, "signed_payload_unreadable")):
            c.case("%s-%s" % (case, surface), "C8", surface, "refuse", code, inputs,
                   ["--allow-classical-only"] if surface in ("offline", "chain") else [], files_of=case,
                   options={"allowClassicalOnly": True},
                   note="signed bytes the reading rule does not read (%s), validly signed" % form)

        def ml_form(env, text, form=form):
            case = "c8-signed-bytes-%s-mldsa87" % form
            c.file(case, "record.json", env)
            c.file(case, "keys.json", keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))))
            for surface, inputs in (("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                                  "act_type": ACT_TYPE}),
                                    ("record", {"record": "record.json", "keys": "keys.json"}),
                                    ("lab", {"receipt": "record.json", "registry": "keys.json",
                                             "act_hash": act_hash(ACT_TYPE, ARGS)})):
                c.case("%s-%s" % (case, surface), "C8", surface, "refuse", "signed_payload_unreadable", inputs, [],
                       files_of=case, note="signed bytes the reading rule does not read (%s), ML-DSA-87 record" % form)

        md = metadata(DEV_ML)
        ml_text = text_of(signed_object(md)).replace('"act_hash":', fragment + ',"act_hash":', 1)
        ml_record_later(raw_text=ml_text, done=ml_form)

    # the record FILE carries a lone surrogate (an escape in the JSON text of the file): the file is not read.
    # The signed text holds U+FFFD where the file writes \ud800: a reader that converts the lone surrogate to U+FFFD
    # before hashing reads one value and checks the signature over other bytes.
    md = metadata(DEV_ED, extra={"account_note": "acct-�"})
    text = text_of(signed_object(md))
    env = envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)
    file_text = json_text(env).replace("\\ufffd", "\\ud800")
    c.file("c8-file-lone-surrogate", "record.json", file_text)
    c.file("c8-file-lone-surrogate", "keys.json", keys_file(ed_entry()))
    for surface, inputs in (("receipt", {"receipt": "record.json", "registry": "keys.json"}),
                            ("lab", {"receipt": "record.json", "registry": "keys.json",
                                     "act_hash": act_hash(ACT_TYPE, ARGS)}),
                            ("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                         "act_type": ACT_TYPE}),
                            ("record", {"record": "record.json", "keys": "keys.json"}),
                            ("chain", {"export": "@export:record.json", "registry": "keys.json"})):
        c.case("c8-file-lone-surrogate-" + surface, "C8", surface, "usage", None, inputs,
               ["--allow-classical-only"] if surface in ("offline", "chain") else [],
               files_of="c8-file-lone-surrogate", options={"allowClassicalOnly": True},
               note="the record file spells a lone surrogate (\\ud800) inside signed_payload; the signed text has U+FFFD")

    # the 1 MiB bound on an input file: exactly at the bound (read) and one byte over (not read)
    for size, expect in ((1048576, "pass"), (1048577, "usage")):
        case = "c8-file-size-%d" % size
        body = json_text(base_env)
        padded = body[:-1] + " " * (size - len(body.encode())) + "\n"
        assert len(padded.encode()) == size
        c.file(case, "record.json", padded)
        c.file(case, "keys.json", keys_file(ed_entry()))
        for surface, inputs in (("receipt", {"receipt": "record.json", "registry": "keys.json"}),
                                ("lab", {"receipt": "record.json", "registry": "keys.json",
                                         "act_hash": act_hash(ACT_TYPE, ARGS)}),
                                ("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                             "act_type": ACT_TYPE})):
            c.case("%s-%s" % (case, surface), "C8", surface, expect, None, inputs,
                   ["--allow-classical-only"] if surface == "offline" else [], files_of=case,
                   note="a record file of %d bytes (the bound is 1,048,576)" % size)

    # the chain's export is an input file like any other: one byte over the bound is not read
    body = json_text({"records": [{"record": base_env}]})
    padded = body[:-1] + " " * (1048577 - len(body.encode())) + "\n"
    assert len(padded.encode()) == 1048577
    c.file("c8-file-size-1048577-export", "export.json", padded)
    c.file("c8-file-size-1048577-export", "keys.json", keys_file(ed_entry()))
    c.case("c8-file-size-1048577-chain", "C8", "chain", "usage", None,
           {"export": "export.json", "registry": "keys.json"}, [], files_of="c8-file-size-1048577-export",
           note="an export file of 1048577 bytes (the bound is 1,048,576)")

    # a wrapper that holds two record forms: never one of them judged in silence
    stmt_md = metadata(DEV_ED)
    stmt_obj = signed_object(stmt_md)
    stmt_obj["receipt_type"] = "requisition.lab.statement.v0"
    stmt_text = text_of(stmt_obj)
    stmt_env = envelope(stmt_text, ed_sign("lab-dev-ed25519", stmt_text), DEV_ED)
    for pair in (("statement", "decision"), ("decision", "record"), ("statement", "record"), ("decision", "receipt")):
        case = "c8-wrapper-%s-and-%s" % pair
        c.file(case, "record.json", {pair[0]: stmt_env, pair[1]: base_env})
        c.file(case, "keys.json", keys_file(ed_entry()))
        c.case(case + "-offline", "C8", "offline", "usage", "record_form_ambiguous",
               {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
               ["--allow-classical-only"], files_of=case,
               note="a wrapper holding two record forms (%s and %s)" % pair)

    # =================================================================== W: an instant is a real date and time
    # (section 1.3 of the record format specification): a signed occurred_at, or an end of the key's window, that has
    # the form YYYY-MM-DDTHH:MM:SSZ and names no real date or time is not read, on every surface and both key paths.
    # Each lies inside the key's window when compared as text, so a reader that checks the form alone passes it. The
    # receipt verifiers answer with their own codes (chapter 10); every other reader with the key rule's (chapter 7).
    not_dates = (("month-13", "2026-13-01T00:00:00Z"), ("month-00", "2027-00-10T12:00:00Z"),
                 ("day-00", "2026-12-00T12:00:00Z"), ("day-31-of-november", "2026-11-31T12:00:00Z"),
                 ("day-29-of-february-2027", "2027-02-29T12:00:00Z"),
                 ("day-29-of-february-2100", "2100-02-29T12:00:00Z"), ("hour-24", "2026-11-20T24:00:00Z"),
                 ("hour-25", "2026-11-20T25:00:00Z"), ("minute-60", "2026-11-20T12:60:00Z"),
                 ("second-60", "2026-11-20T23:59:60Z"), ("second-61", "2026-11-20T12:00:61Z"))
    real_dates = (("day-29-of-february-2028", "2028-02-29T12:00:00Z"), ("last-second-of-a-day", "2026-11-20T23:59:59Z"),
                  ("day-29-of-february-2400", "2400-02-29T00:00:00Z"))
    ml_entry_w = lambda **kw: key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix), **kw)

    def w_rows(case, path, env, keys, expect, code_receipt, code_rule, note):
        c.file(case, "record.json", env)
        c.file(case, "keys.json", keys)
        ed = path == "ed25519"
        surfaces = [("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                 "act_type": ACT_TYPE}, ["--allow-classical-only"] if ed else [], code_rule),
                    ("record", {"record": "record.json", "keys": "keys.json"}, [], code_rule),
                    ("chain", {"export": "@export:record.json", "registry": "keys.json"},
                     ["--allow-classical-only"] if ed else [], code_rule)]
        if ed:
            surfaces.append(("receipt", {"receipt": "record.json", "registry": "keys.json"}, [], code_receipt))
        if ed or expect == "refuse":
            surfaces.append(("lab", {"receipt": "record.json", "registry": "keys.json",
                                     "act_hash": act_hash(ACT_TYPE, ARGS)}, [], code_rule))
        for surface, inputs, flags, code in surfaces:
            c.case("%s-%s" % (case, surface), "W", surface, expect, code if expect == "refuse" else None, inputs,
                   flags, files_of=case, options={"allowClassicalOnly": True} if ed else {},
                   note="%s (%s record)" % (note, path))

    for name, at in not_dates + real_dates:
        expect = "refuse" if (name, at) in not_dates else "pass"
        env, _ = ed_record(occurred=at)
        w_rows("w-signed-instant-%s-ed25519" % name, "ed25519", env, keys_file(ed_entry()), expect,
               "signed_occurred_at_unreadable", "signed_instant_unreadable", "the signed occurred_at %s" % at)

        def ml_w(env, text, name=name, at=at, expect=expect):
            w_rows("w-signed-instant-%s-mldsa87" % name, "mldsa87", env, keys_file(ed_entry(), ml_entry_w()), expect,
                   None, "signed_instant_unreadable", "the signed occurred_at %s" % at)

        ml_record_later(raw_text=text_of(signed_object(metadata(DEV_ML), occurred=at)), done=ml_w)
    for name, change, code_receipt in (
            ("valid-to-hour-24", {"valid_to": "2026-11-20T24:00:00Z"}, "key_valid_to_unreadable"),
            ("valid-to-day-31-of-november", {"valid_to": "2026-11-31T00:00:00Z"}, "key_valid_to_unreadable"),
            ("valid-from-day-31-of-september", {"valid_from": "2026-09-31T00:00:00Z"}, "key_valid_from_unusable"),
            ("valid-from-second-60", {"valid_from": "2026-11-01T00:00:60Z"}, "key_valid_from_unusable")):
        w_rows("w-window-%s-ed25519" % name, "ed25519", base_env, keys_file(ed_entry(**change)), "refuse",
               code_receipt, "key_window_unreadable", "a key window of %s" % change)
    w_rows("w-window-valid-to-last-second-of-november-ed25519", "ed25519", base_env,
           keys_file(ed_entry(valid_to="2026-11-30T23:59:59Z")), "pass", None, None,
           "control: a key window that ends at 2026-11-30T23:59:59Z")

    # =================================================================== C14: empty act type
    md_empty = metadata(DEV_ED, act_type="")
    empty_text = text_of(signed_object(md_empty))
    empty_env = envelope(empty_text, ed_sign("lab-dev-ed25519", empty_text), DEV_ED)
    c.file("c14-empty-act-type", "record.json", empty_env)
    c.file("c14-empty-act-type", "keys.json", keys_file(ed_entry()))
    c.case("c14-empty-act-type-offline", "C14", "offline", "usage", None,
           {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ""},
           ["--allow-classical-only"], files_of="c14-empty-act-type",
           note="an empty act type, with a record whose signed act hash was derived over it")
    c.case("c14-empty-act-type-record", "C14", "record", "usage", None, {"record": "record.json", "keys": "keys.json"},
           [], files_of="c14-empty-act-type", options={"allowClassicalOnly": True}, expect_act_type="",
           note="an empty act type given as the expected act")

    # =================================================================== hands: both spellings keep verifying
    # (the earlier spelling of the same value, signed by records before 2026-11-19, is the one the kit's own
    # record/decision.json carries: the kit's verify.sh runs it)
    for label, hands in (("current", "one-person"),):
        env, _ = ed_record(hands=hands)
        case = "hands-%s-spelling" % label
        c.file(case, "record.json", env)
        c.file(case, "keys.json", keys_file(ed_entry()))
        c.case(case + "-lab", "hands", "lab", "pass", None,
               {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)}, [],
               files_of=case, note="the signed hands label in its %s spelling" % label)
        c.case(case + "-offline", "hands", "offline", "pass", None,
               {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
               ["--allow-classical-only"], files_of=case)

    # =================================================================== C1 / C2 / C3: the witness policy
    text, proof, root = checkpoint_set(base_env)
    both = text + "\n" + log_line(text) + cosig_line(text, "w1") + cosig_line(text, "w2")
    one = text + "\n" + log_line(text) + cosig_line(text, "w1")

    def policy(*lines):
        return "".join(line + "\n" for line in lines)

    good = policy("log " + log_vkey(), "witness w1 " + witness_vkey("w1"), "witness w2 " + witness_vkey("w2"),
                  "group g 2 w1 w2", "quorum g")

    def cp_case(case, klass, policy_text, note_text, expect, code, note, proof_doc=None, record=None):
        c.file(case, "record.json", record or base_env)
        c.file(case, "keys.json", keys_file(ed_entry()))
        c.file(case, "policy.txt", policy_text.encode("utf-8") if isinstance(policy_text, str) else policy_text)
        c.file(case, "note.txt", note_text)
        c.file(case, "inclusion.json", proof_doc or proof)
        c.case(case, klass, "receipt", expect, code,
               {"receipt": "record.json", "registry": "keys.json", "checkpoint": "note.txt",
                "inclusion_proof": "inclusion.json", "witness_policy": "policy.txt"}, note=note)

    cp_case("c1-control-two-of-two", "C1", good, both, "pass", None, "control: 2 of 2 witnesses cosigned")
    cp_case("c1-control-one-of-two", "C1", good, one, "refuse", "checkpoint_quorum_not_met",
            "control: 2 of 2 asked, one witness cosigned")
    # one key under two witness names, the note's one cosignature counted for both
    same_key = policy("log " + log_vkey(), "witness a " + witness_vkey("w1"), "witness b " + witness_vkey("w1"),
                      "group g 2 a b", "quorum g")
    cp_case("c1-one-vkey-two-witness-names", "C1", same_key, one, "usage", None,
            "one witness vkey under two policy names; the note carries one cosignature")
    _, w1_pub = ed_key("witness-w1")
    relabel = policy("log " + log_vkey(), "witness a " + witness_vkey("w1"),
                     "witness b " + vkey("relabelled.conformance.invalid", b"\x04", w1_pub), "group g 2 a b",
                     "quorum g")
    relabelled_note = (text + "\n" + log_line(text) + cosig_line(text, "w1")
                       + cosig_line(text, "w1", label_name="relabelled.conformance.invalid", label_key=w1_pub))
    cp_case("c1-one-raw-key-two-vkey-names", "C1", relabel, relabelled_note, "usage", None,
            "one raw witness key under two vkey names; the note carries the same cosignature bytes under both")
    cp_case("c1-group-member-repeated", "C1",
            policy("log " + log_vkey(), "witness w1 " + witness_vkey("w1"), "witness w2 " + witness_vkey("w2"),
                   "group g 2 w1 w1", "quorum g"), one, "usage", None, "a group names one member twice (2 of w1 w1)")
    cp_case("c1-group-all-member-repeated", "C1",
            policy("log " + log_vkey(), "witness w1 " + witness_vkey("w1"), "group g all w1 w1", "quorum g"), one,
            "usage", None, "a group 'all' names one member twice")
    for kind, line in (("log", "log %s extra" % log_vkey()), ("witness", "witness w2 %s extra" % witness_vkey("w2")),
                       ("quorum", "quorum g extra")):
        lines = ["log " + log_vkey(), "witness w1 " + witness_vkey("w1"), "witness w2 " + witness_vkey("w2"),
                 "group g 2 w1 w2", "quorum g"]
        index = {"log": 0, "witness": 2, "quorum": 4}[kind]
        lines[index] = line
        cp_case("c1-trailing-field-%s" % kind, "C1", policy(*lines), both, "usage", None,
                "a %s line carries a field after its last one" % kind)
    cp_case("c1-trailing-field-quorum-none", "C1", policy("log " + log_vkey(), "quorum none g"), both, "usage", None,
            "quorum none followed by another field")
    cp_case("c1-log-line-twice", "C1",
            policy("log " + log_vkey(), "log " + log_vkey(), "witness w1 " + witness_vkey("w1"),
                   "witness w2 " + witness_vkey("w2"), "group g 2 w1 w2", "quorum g"), both, "usage", None,
            "one log key on two log lines")
    _, log_pub = ed_key("log-1")
    cp_case("c1-log-key-also-witness", "C1",
            policy("log " + log_vkey(), "witness w1 " + witness_vkey("w1"),
                   "witness w9 " + vkey("same-as-log.conformance.invalid", b"\x04", log_pub), "group g 2 w1 w9",
                   "quorum g"),
            text + "\n" + log_line(text) + cosig_line(text, "w1")
            + cosig_line(text, "same-as-log.conformance.invalid", key_name="log-1"), "usage", None,
            "the log's raw key is also named as a witness key, and cosigns as that witness")
    cp_case("c1-component-named-none", "C1",
            policy("log " + log_vkey(), "witness none " + witness_vkey("w1"), "quorum none"),
            text + "\n" + log_line(text), "usage", None,
            "a witness named none, the word quorum none uses; the note has no cosignature")
    # ONE PATH PER WITNESS: a policy in which a witness is reached from the quorum by more than one path is malformed
    # and refused (checkpoint_witness_reached_twice), whatever the note carries; nesting that reaches each witness once
    # is read. The rows run on the receipt surface, and the first one also through lab-verify and verify_offline.
    w123 = ["log " + log_vkey()] + ["witness %s %s" % (w, witness_vkey(w)) for w in ("w1", "w2", "w3")]
    three = both + cosig_line(text, "w3")
    nested = (
        ("c1-paths-nested-group-and-witness", ["group g1 1 w1", "group g2 2 g1 w1", "quorum g2"], one,
         "refuse", "checkpoint_witness_reached_twice",
         "2 of {a group of w1, w1}: w1 reached by two paths; the note carries w1's cosignature alone"),
        ("c1-paths-nested-group-and-witness-all-cosigned", ["group g1 1 w1", "group g2 2 g1 w1", "quorum g2"], three,
         "refuse", "checkpoint_witness_reached_twice",
         "the same policy with every witness cosigned: the policy is refused, not the note"),
        ("c1-paths-two-groups-one-witness", ["group a 1 w1", "group b 1 w1", "group g 2 a b", "quorum g"], one,
         "refuse", "checkpoint_witness_reached_twice", "2 of {1 of w1, 1 of w1} under one parent: w1 by two paths"),
        ("c1-paths-two-groups-one-witness-any-all", ["group a any w1 w2", "group b all w1 w3", "group g 2 a b",
                                                     "quorum g"], three, "refuse", "checkpoint_witness_reached_twice",
         "two groups (any, all) under one parent both name w1"),
        ("c1-paths-depth-3", ["group a any w1 w2", "group b any a w3", "group c 2 b w1", "quorum c"], three, "refuse",
         "checkpoint_witness_reached_twice", "w1 reached through c, b, a (depth 3) and directly under c"),
        ("c1-paths-diamond-at-depth-3", ["group a 1 w1", "group b 1 a", "group c 1 a", "group d 2 b c",
                                          "quorum d"], one, "refuse", "checkpoint_witness_reached_twice",
         "w1 reached at depth 3 through two groups that both name one group"),
        ("c1-paths-control-nested", ["group a any w1 w2", "group b 1 w3", "group top all a b", "quorum top"], three,
         "pass", None, "control: nesting that reaches each witness once is read and met"),
        ("c1-paths-control-nested-depth-3", ["group a 1 w1", "group b 1 a", "group c 2 b w2", "quorum c"], both,
         "pass", None, "control: w1 at depth 3 and w2 at depth 1, each by one path"),
        ("c1-paths-control-nested-not-met", ["group a 1 w1", "group b 1 a", "group c 2 b w2", "quorum c"], one,
         "refuse", "checkpoint_quorum_not_met", "control: the legal nesting above with w1 alone does not meet 2"),
        ("c1-paths-control-overlap-outside-quorum", ["group a 1 w1", "group b 1 w1", "quorum a"], one, "pass", None,
         "control: two groups name w1, and only one of them is under the quorum: one path from the quorum"),
    )
    for case, lines, note_text, expect, code, note in nested:
        cp_case(case, "C1", policy(*(w123 + lines)), note_text, expect, code, note)
    first = nested[0][0]
    checkpoint_inputs = {"checkpoint": "note.txt", "inclusion_proof": "inclusion.json", "witness_policy": "policy.txt"}
    c.case(first + "-lab", "C1", "lab", "refuse", "checkpoint_witness_reached_twice",
           dict(checkpoint_inputs, receipt="record.json", registry="keys.json", act_hash=act_hash(ACT_TYPE, ARGS)),
           files_of=first, note="as %s, through lab-verify" % first)
    c.case(first + "-offline", "C1", "offline", "refuse", "checkpoint_witness_reached_twice",
           dict(checkpoint_inputs, record="record.json", registry="keys.json", arguments="@args", act_type=ACT_TYPE),
           ["--allow-classical-only"], files_of=first, note="as %s, through verify_offline" % first)
    cp_case("c3-no-log-line", "C3",
            policy("witness w1 " + witness_vkey("w1"), "witness w2 " + witness_vkey("w2"), "group g 2 w1 w2",
                   "quorum g"), both, "usage", None, "control: a policy with no log line is not read")
    for threshold in ("02", "+2"):
        cp_case("c2-threshold-%s" % ("leading-zero" if threshold == "02" else "plus-sign"), "C2",
                policy("log " + log_vkey(), "witness w1 " + witness_vkey("w1"), "witness w2 " + witness_vkey("w2"),
                       "group g %s w1 w2" % threshold, "quorum g"), both, "usage", None,
                "control: a group threshold written %r" % threshold)
    # every character Python's str.split() or Elixir's default string split may take as white space, as a separator
    separators = [c_ for c_ in range(0x110000) if c_ not in (0x20, 0x0A) and len(("a" + chr(c_) + "b").split()) == 2]
    separators += [0x180E, 0x200B, 0xFEFF]
    for cp in sorted(set(separators)):
        lines = ["log " + log_vkey(), "witness w1 " + witness_vkey("w1"), "witness w2 " + witness_vkey("w2"),
                 "group g" + chr(cp) + "2 w1 w2", "quorum g"]
        cp_case("c2-separator-u%04x" % cp, "C2", policy(*lines), both, "usage", None,
                "U+%04X between two fields of a group line" % cp)
    # a construction two readers split differently: NBSP joins "g" and "2"; a witness is named "1"
    nbsp = policy("log " + log_vkey(), "witness 1 " + witness_vkey("w2"), "witness w1 " + witness_vkey("w1"),
                  "witness w2 " + witness_vkey("w3"), "group G 2 1 w1 w2", "quorum G 2")
    cp_case("c2-nbsp-two-quorums", "C2", nbsp, one, "usage", None,
            "a policy two readers split differently (NBSP inside a group name; a witness named 1)")
    cp_case("c2-non-ascii-comment", "C2", good + "# café\n", both, "usage", None,
            "a comment holding a character outside printable ASCII")
    cp_case("c2-tab-separator", "C2", good.replace("group g 2", "group\tg 2"), both, "usage", None,
            "a tab between two fields")
    cp_case("c2-crlf-lines", "C2", good.replace("\n", "\r\n"), both, "usage", None, "lines ended by CR LF")
    cp_case("c2-control-double-space", "C2", good.replace("group g 2", "group  g   2"), both, "pass", None,
            "control: two or more spaces between fields are one separator")
    # null written where a member is optional : present, and of the wrong form
    cp_case("c2-cosignature-null", "C2", good, both, "refuse", "checkpoint_leaf_malformed",
            "the record file's cosignature member is null", record=dict(base_env, cosignature=None))
    cp_case("c2-proof-hash-null", "C2", good, both, "refuse", "checkpoint_proof_malformed",
            "the inclusion proof's hash member is null", proof_doc=dict(proof, hash=None))
    cp_case("c2-proof-leaf-hash-null", "C2", good, both, "refuse", "checkpoint_inclusion_invalid",
            "the inclusion proof's leaf_hash member is null", proof_doc=dict(proof, leaf_hash=None))

    # =================================================================== F: a record of another family
    for label, change in (("profile-production", {"profile": "production"}),
                          ("receipt-type-v1", None)):
        md = metadata(DEV_ED, extra=change)
        obj = signed_object(md)
        if change is None:
            obj["receipt_type"] = "requisition.decision.v1"
        text = text_of(obj)
        env = envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)
        case = "f-family-%s" % label
        c.file(case, "record.json", env)
        c.file(case, "keys.json", keys_file(ed_entry()))
        c.case(case + "-lab", "F", "lab", "refuse", "record_family_unsupported",
               {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)}, [],
               files_of=case, note="a record outside the lab v0 family (%s): not judged, never accused" % label)
        c.case(case + "-offline", "F", "offline", "refuse", "record_family_unsupported",
               {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
               ["--allow-classical-only"], files_of=case,
               note="a record outside the lab v0 family (%s), through verify_offline" % label)

    # =================================================================== C10: held state
    def held_case(case, surface, inputs, flags, expect, code, held_after, note):
        c.file(case, "record.json", base_env)
        c.file(case, "keys.json", keys_file(ed_entry()))
        c.file(case, "policy.txt", good)
        c.file(case, "note.txt", both)
        c.file(case, "inclusion.json", proof)
        inputs = dict(inputs, checkpoint="note.txt", inclusion_proof="inclusion.json", witness_policy="policy.txt",
                      held_state="@scratch:held.json")
        c.case(case, "C10", surface, expect, code, inputs, flags + ["--write-held-state"], held_after=held_after,
               note=note)

    held_case("c10-receipt-pass-writes", "receipt", {"receipt": "record.json", "registry": "keys.json"}, [], "pass",
              None, {"log_keys": [log_key_digest()], "origin": ORIGIN, "size": 3, "root": b64(root)},
              "control: a pass with no held file writes the checkpoint's size")
    held_case("c10-lab-refusal-writes-nothing", "lab",
              {"receipt": "record.json", "registry": "keys.json", "act_hash": "00" * 48}, [], "refuse",
              "lab_act_hash_mismatch", None, "lab-verify refuses the record after the checkpoint held: no write")
    held_case("c10-offline-refusal-writes-nothing", "offline",
              {"record": "record.json", "registry": "keys.json", "arguments": "@args-other", "act_type": ACT_TYPE},
              ["--allow-classical-only"], "refuse", "act_hash_mismatch", None,
              "verify_offline refuses the binding after the checkpoint held: no write")
    held_case("c10-offline-pass-writes", "offline",
              {"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
              ["--allow-classical-only"], "pass", None, {"log_keys": [log_key_digest()], "origin": ORIGIN, "size": 3, "root": b64(root)},
              "control: a verify_offline pass writes the checkpoint's size")

    # =================================================================== C11: a helper run without a hash pin
    zeroed = dict(base_env, signature=b64(bytes(64)))
    c.file("c11-planted-verify-receipt", "record.json", zeroed)
    c.file("c11-planted-verify-receipt", "keys.json", keys_file(ed_entry()))
    c.file("c11-planted-verify-receipt", "planted_verify_receipt.py",
           "# SPDX-License-Identifier: Apache-2.0\n# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)\nimport sys\nprint('VERIFIED — planted')\nprint()\nprint('A pass shows these bytes were signed under "
           "the key you supplied. It is not permission to act. Whether an action may run is decided by the issuing "
           "system when it runs.')\nsys.exit(0)\n")
    c.case("c11-planted-verify-receipt-lab", "C11", "lab", "refuse", "helper_hash_mismatch",
           {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS),
            "plant": "planted_verify_receipt.py"}, files_of="c11-planted-verify-receipt",
           note="a verify_receipt.py that always passes sits beside lab-verify; the record's signature is zeroed")

    # =================================================================== C6 / C13: kit scripts
    c.case("c6-statement-copied-over-decision", "C6", "kit", "refuse", None, {"script": "verify.sh",
                                                                               "mutate": "copy-statement-over-decision"},
           note="the kit's record/statement.json copied over record/decision.json")
    c.case("c13-interop-one-line-cases", "C13", "kit", "refuse", None, {"script": "interop/run-all.sh",
                                                                         "mutate": "one-line-cases"},
           note="interop/run-all.sh given a cases file of one line")

    # =================================================================== K, R, Q and D (added 2026-11-29)
    # K: the envelope's key_id is bound to the signed metadata.key_id wherever the metadata signs one (key_id_mismatch),
    # and a key's standing is its PUBLIC KEY's: one public key under two ids takes the strictest standing of its
    # entries (a revoked, compromised or retired entry beats an active one; the narrower window holds), and a key file
    # with an entry that fails its own form is refused as a whole (key_file_malformed): no entry is dropped in silence.
    # R: one reading rule (an integer outside +-(2^53-1) is not read) and one key rule (a retired key with no valid_to,
    # a key file entry whose algorithm is absent or not exactly ed25519 or mldsa87, signed metadata that is not an
    # object) on every surface, the receipt verifiers' included; an absent receipt_hash is a refusal everywhere.
    # Q: the post-quantum expectation (a key file that holds an mldsa87 entry) and a stripped co-signature on the
    # receipt and lab surfaces too; a member cosignature that is not a co-signature is none (stripped). D: a pass of
    # verify_offline under a development key is a lab pass (exit 8).
    ED_V1 = "requisition_lab_dev_ed25519_v1"  # a second id for the corpus's development Ed25519 key
    all5 = lambda: (("receipt", {"receipt": "record.json", "registry": "keys.json"}, []),
                    ("lab", {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)}, []),
                    ("offline", {"record": "record.json", "registry": "keys.json", "arguments": "@args",
                                 "act_type": ACT_TYPE}, ["--allow-classical-only"]),
                    ("record", {"record": "record.json", "keys": "keys.json"}, []),
                    ("chain", {"export": "@export:record.json", "registry": "keys.json"}, ["--allow-classical-only"]))

    def rows(case, klass, record, keys, answers, note, flags_by=None, options=None):
        """One case on every surface `answers` names: {surface: (answer, code)}."""
        c.file(case, "record.json", record)
        c.file(case, "keys.json", keys)
        for surface, inputs, flags in all5():
            if surface not in answers:
                continue
            answer, code = answers[surface]
            flags = list((flags_by or {}).get(surface, flags))
            c.case("%s-%s" % (case, surface), klass, surface, answer, code, inputs, flags, files_of=case,
                   options=dict({"allowClassicalOnly": True}, **(options or {})), note=note)

    def five(receipt, lab, offline, record, chain):
        return {"receipt": receipt, "lab": lab, "offline": offline, "record": record, "chain": chain}

    PASS = ("pass", None)
    two_ids = lambda a=None, b=None: keys_file(ed_entry(**(a or {})), dict(ed_entry(**(b or {})), key_id=ED_V1))
    relabelled = dict(base_env, key_id=ED_V1)
    # K1: the envelope relabelled to another id of the same public key, both ids active
    rows("k-relabelled-to-another-id", "K", relabelled, two_ids(),
         five(*[("refuse", "key_id_mismatch")] * 5),
         "the record signed under %s (signed metadata.key_id) is presented under %s, which holds the same public key: "
         "the envelope's key_id is not the signed one" % (DEV_ED, ED_V1))
    rows("k-control-two-ids-one-key", "K", base_env, two_ids(), five(*[PASS] * 5),
         "control: one public key under two active ids; the record is presented under the id it signs")
    # K2..K5: the record presented under its own id; the other id of its public key has a worse standing
    for name, other, receipt_answer, rule_code in (
            ("revoked", {"status": "revoked"}, ("refuse", "key_status_not_active"), "key_revoked"),
            ("compromised", {"status": "compromised", "status_changed_at": "2026-11-15T00:00:00Z"},
             ("refuse", None), "key_revoked"),
            ("window-closed", {"status": "retired", "valid_to": "2026-11-10T00:00:00Z"},
             ("refuse", "signed_outside_key_validity"), "key_not_valid_at_signing"),
            ("window-opens-later", {"valid_from": "2026-11-21T00:00:00Z"},
             ("refuse", "signed_outside_key_validity"), "key_not_valid_at_signing"),
            ("retired-no-end", {"status": "retired"}, ("refuse", "key_status_not_active"), "key_status_unusable"),
            ("status-unknown", {"status": "suspended"}, ("refuse", "key_status_not_active"), "key_status_unusable")):
        rows("k-other-id-%s" % name, "K", base_env, two_ids(b=other),
             five(receipt_answer, *[("refuse", rule_code)] * 4),
             "one public key under %s and %s; %s's entry is %s: the record under %s takes the strictest standing of "
             "the two" % (DEV_ED, ED_V1, ED_V1, json.dumps(other, sort_keys=True), DEV_ED))
    # an entry that fails its own form is never dropped: the key file is refused as a whole (default deny)
    # (the row's id is the one it had when it was the control of the earlier reading, which dropped such an entry)
    rows("k-control-other-id-fingerprint-mismatch", "K", base_env,
         two_ids(b={"status": "revoked", "public_key_fingerprint": "00" * 32}), five(*[("refuse", "key_file_malformed")] * 5),
         "the second id's entry for the same public key is revoked and fails its own fingerprint: an entry that fails "
         "its own form is never dropped, the key file is refused as a whole")
    # K6: a record relabelled to the other id of its public key, its own id refused
    rows("k-relabelled-from-compromised-id", "K", relabelled,
         two_ids(a={"status": "compromised", "status_changed_at": "2026-11-15T00:00:00Z"}),
         five(("refuse", "key_id_mismatch"), *[("refuse", "key_revoked")] * 4),
         "the record's own id is compromised and the envelope is relabelled to the other id of its public key")
    rows("k-relabelled-from-retired-id", "K", relabelled,
         two_ids(a={"status": "retired", "valid_to": "2026-11-10T00:00:00Z"}, b={"valid_from": "2026-11-10T00:00:00Z"}),
         five(("refuse", "key_id_mismatch"), *[("refuse", "key_not_valid_at_signing")] * 4),
         "the record's own id was retired before its instant; the other id of its public key starts then; relabelled")
    # K7: a signed metadata.key_id that is not text is never the envelope's
    for name, value in (("null", None), ("number", 1), ("other-id", ED_V1)):
        md = metadata(DEV_ED, extra={"key_id": value})
        text = text_of(signed_object(md))
        env = envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)
        rows("k-signed-key-id-%s" % name, "K", env, keys_file(ed_entry()), five(*[("refuse", "key_id_mismatch")] * 5),
             "the signed metadata.key_id is %s; the envelope's is %s" % (json.dumps(value), DEV_ED))
    # K8: THE KEY FILE IS ONE TRUST ROOT (default deny): after the record's own entry passes its own checks, every other
    # entry of the key file is checked for its form (an object; a key_id that is text; a public_key that is canonical
    # base64 of the algorithm's length; a public_key_fingerprint that is the lowercase hex SHA-256 of those bytes; a
    # valid_from that is an instant and a valid_to that is null, absent or an instant); one that fails refuses the key
    # file as a whole (key_file_malformed), so no entry is ever dropped in silence. The record is the base record under
    # its own id, active and well formed; the other entry holds the same public key under another id and is compromised
    # (what a holder of the compromised key presents), or holds another key.
    malformed = ("refuse", "key_file_malformed")
    pk_text = b64(ed_pub)
    compromised = {"status": "compromised", "status_changed_at": "2026-11-15T00:00:00Z"}
    for name, change in (
            ("fingerprint-upper", {"public_key_fingerprint": fingerprint(ed_pub).upper()}),
            ("fingerprint-absent", "drop:public_key_fingerprint"),
            ("fingerprint-wrong", {"public_key_fingerprint": "00" * 32}),
            ("fingerprint-number", {"public_key_fingerprint": 5}),
            ("public-key-unpadded", {"public_key": pk_text.rstrip("=")}),
            ("public-key-newline", {"public_key": pk_text[:20] + "\n" + pk_text[20:]}),
            ("public-key-trailing-space", {"public_key": pk_text + " "}),
            ("public-key-unused-bits", {"public_key": noncanonical_spellings(ed_pub)[0]}),
            ("public-key-hex", {"public_key": ed_pub.hex()}),
            ("public-key-absent", "drop:public_key"),
            ("public-key-number", {"public_key": 5}),
            ("key-id-absent", "drop:key_id"),
            ("key-id-number", {"key_id": 5}),
            ("key-id-null", {"key_id": None}),
            ("valid-from-absent", "drop:valid_from"),
            ("valid-from-not-a-day", {"valid_from": "2026-02-30T00:00:00Z"}),
            ("valid-to-not-a-day", {"valid_to": "2026-02-30T00:00:00Z"}),
            ("valid-to-number", {"valid_to": 5})):
        other = dict(ed_entry(**compromised), key_id=ED_V1)
        if isinstance(change, str):
            del other[change[5:]]
        else:
            other.update(change)
        rows("k-file-other-entry-%s" % name, "K", base_env, keys_file(ed_entry(), other), five(*[malformed] * 5),
             "the key file's other entry for the record's public key is compromised and its %s fails its own form: "
             "the key file is refused as a whole, never read without it" % name.replace("-", " "))
    for name, item in (("null", None), ("text", "entry"), ("list", []), ("number", 5)):
        rows("k-file-entry-not-an-object-%s" % name, "K", base_env, keys_file(ed_entry(), item), five(*[malformed] * 5),
             "the key file's entries hold %s beside the record's entry: an entry that is not an object is never "
             "dropped" % json.dumps(item))
    # another public key's entry that fails its own form: the key file is one trust root
    _, other_pub = ed_key("conformance-other-ed25519")
    n = 0
    while "+" not in b64(other_pub) and "/" not in b64(other_pub):
        n += 1
        _, other_pub = ed_key("conformance-other-ed25519-%d" % n)
    other_text = b64(other_pub)
    for name, change in (("fingerprint-wrong", {"public_key_fingerprint": "00" * 32}),
                         ("public-key-url-safe", {"public_key": other_text.replace("+", "-").replace("/", "_")}),
                         ("public-key-31-bytes", {"public_key": b64(other_pub[:31]),
                                                  "public_key_fingerprint": fingerprint(other_pub[:31])})):
        other = key_entry("requisition_lab_other_ed25519", "ed25519", other_pub)
        other.update(change)
        rows("k-file-other-key-%s" % name, "K", base_env, keys_file(ed_entry(), other), five(*[malformed] * 5),
             "the key file also holds another public key's active entry whose %s fails its own form: the key file "
             "is refused as a whole, whichever entry the record names" % name.replace("-", " "))
    # the same on the ML-DSA-87 path, where lab-verify runs no verify_receipt.py: an ML-DSA-87 record under its own entry,
    # the key file also holding its public key under another id, compromised, its fingerprint in upper case
    def k_file_mldsa87(env, _text):
        ml_raw = ml.public(ml_pub_ix)
        other = dict(key_entry(DEV_ML, "mldsa87", ml_raw, status="compromised",
                               status_changed_at="2026-11-15T00:00:00Z"),
                     key_id="requisition_lab_dev_mldsa87_v1", public_key_fingerprint=fingerprint(ml_raw).upper())
        rows("k-file-mldsa87-record-other-entry-fingerprint-upper", "K", env,
             keys_file(key_entry(DEV_ML, "mldsa87", ml_raw), other),
             {"lab": malformed, "offline": malformed, "record": malformed, "chain": malformed},
             "an ML-DSA-87 record under its own entry; the key file's other entry for the same public key is compromised "
             "and its fingerprint is in upper case: the key file is refused as a whole on the ML-DSA-87 path too",
             flags_by={"offline": [], "chain": []}, options={"allowClassicalOnly": False})

    ml_record_later(done=k_file_mldsa87)
    rows("k-file-control-other-key-well-formed", "K", base_env,
         keys_file(ed_entry(), key_entry("requisition_lab_other_ed25519", "ed25519", other_pub)), five(*[PASS] * 5),
         "control: the key file also holds another public key's active entry, well formed")

    # R1: the integer bound of the reading rule, +-(2^53-1), in the signed bytes and in a key file
    for form, fragment, expect in (("integer-2-53", '"x":9007199254740992', "refuse"),
                                   ("integer-negative-2-53", '"x":-9007199254740992', "refuse"),
                                   ("integer-400-digits", '"x":' + "1" * 400, "refuse"),
                                   ("integer-2-53-minus-1", '"x":9007199254740991', "pass"),
                                   ("integer-negative-2-53-minus-1", '"x":-9007199254740991', "pass")):
        text = with_form(fragment)
        env = envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)
        if expect == "pass":
            answers = five(*[PASS] * 5)
        else:
            answers = five(("refuse", "signed_occurred_at_unreadable"), ("refuse", "signed_occurred_at_unreadable"),
                           *[("refuse", "signed_payload_unreadable")] * 3)
        rows("r-signed-bytes-%s" % form, "R", env, keys_file(ed_entry()), answers,
             "signed bytes holding %s (the bound is +-(2^53-1)), validly signed" % fragment[4:][:40])
    for form, value, expect in (("integer-2-53", 9007199254740992, "usage"), ("integer-2-53-minus-1", 9007199254740991, "pass")):
        entry = ed_entry()
        keys_text = json_text(keys_file(entry)).replace('"algorithm": "ed25519"', '"algorithm": "ed25519",\n   "x": %d' % value, 1)
        answers = (five(*[PASS] * 5) if expect == "pass"
                   else five(("usage", None), ("usage", None), ("usage", None), ("usage", "key_file_unreadable"), ("usage", None)))
        rows("r-key-file-%s" % form, "R", base_env, keys_text, answers,
             "a key file entry holding a member of %d (the bound is +-(2^53-1))" % value)
    # R2: a retired key with no valid_to, null or absent, is no standing
    for name, change in (("null", {"valid_to": None}), ("absent", "drop")):
        entry = ed_entry(status="retired")
        if change == "drop":
            del entry["valid_to"]
        rows("r-key-retired-valid-to-%s" % name, "R", base_env, keys_file(entry),
             five(("refuse", "key_status_not_active"), *[("refuse", "key_status_unusable")] * 4),
             "the record's key entry is retired and its valid_to is %s" % name)
    # R3: the key file form: every object entry names its algorithm exactly ed25519 or mldsa87
    for name, value in (("Ed25519", "Ed25519"), ("upper", "ED25519"), ("trailing-space", "ed25519 "), ("empty", ""),
                        ("null", None), ("number", 25519), ("absent", "drop")):
        entry = ed_entry()
        if value == "drop":
            del entry["algorithm"]
        else:
            entry["algorithm"] = value
        rows("r-key-algorithm-%s" % name, "R", base_env, keys_file(entry), five(*[("usage", "key_algorithm_unknown")] * 5),
             "the record's key entry names algorithm %s" % ("no algorithm" if value == "drop" else json.dumps(value)))
    rows("r-key-algorithm-other-entry", "R", base_env,
         keys_file(ed_entry(), dict(ed_entry(), key_id="requisition_lab_other", algorithm="ML-DSA-87")),
         five(*[("usage", "key_algorithm_unknown")] * 5),
         "another entry of the key file names algorithm \"ML-DSA-87\": the file is not read, whichever entry is asked for")
    # R4: the signed metadata is an object
    for name, value in (("array", []), ("null", None), ("string", "lab"), ("absent", "drop")):
        obj = signed_object(metadata(DEV_ED))
        if value == "drop":
            del obj["metadata"]
        else:
            obj["metadata"] = value
        text = text_of(obj)
        env = envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)
        rows("r-signed-metadata-%s" % name, "R", env, keys_file(ed_entry()),
             five(("refuse", "signed_metadata_missing"), ("refuse", "signed_metadata_missing"),
                  ("refuse", "signed_payload_unreadable"), ("refuse", "signed_metadata_missing"),
                  ("refuse", "signed_metadata_missing")),
             "the signed metadata is %s" % ("absent" if value == "drop" else json.dumps(value)))
    # R5: an envelope with no receipt_hash, or one that is not text, is refused (an accusation), on every surface
    # that reads an envelope; a library refuses it as no four-field envelope
    for name, value in (("absent", "drop"), ("number", 5), ("null", None)):
        env = dict(base_env)
        if value == "drop":
            del env["receipt_hash"]
        else:
            env["receipt_hash"] = value
        answers = five(*[("refuse", "receipt_hash_missing")] * 3, ("refuse", "record_malformed"), None)
        del answers["chain"]
        rows("r-receipt-hash-%s" % name, "R", env, keys_file(ed_entry()), answers,
             "the envelope's receipt_hash is %s" % ("absent" if value == "drop" else json.dumps(value)))
    # R6: a signature that is not text: the record file is not a record (usage); a library refuses it as no envelope
    rows("r-signature-number", "R", dict(base_env, signature=5), keys_file(ed_entry()),
         {"receipt": ("usage", None), "lab": ("usage", None), "offline": ("usage", None),
          "record": ("refuse", "record_malformed")},
         "the envelope's signature is the number 5")

    # D: verify_offline's pass under a development key is a lab pass (exit 8, lab_dev_key), as lab-verify's is;
    # under a lab KMS key it is exit 0
    rows("d-offline-dev-key", "D", base_env, keys_file(ed_entry()), {"offline": ("pass", "lab_dev_key")},
         "a development key's pass through verify_offline, the development signer accepted: exit 8, lab_dev_key",
         flags_by={"offline": ["--allow-classical-only", "--accept-signer", "dev"]})
    KMS_ED = "requisition_lab_kms_ed25519_00000000-0000-4000-8000-000000000001"
    kms_md = metadata(KMS_ED, extra={"signer": "kms", "kms_key_arn": "arn:aws:kms:us-east-1:000000000000:key/"
                                                                       "00000000-0000-4000-8000-000000000001"})
    kms_text = text_of(signed_object(kms_md))
    _, kms_pub = ed_key("lab-kms-ed25519")
    kms_env = envelope(kms_text, ed_sign("lab-kms-ed25519", kms_text), KMS_ED)
    rows("d-offline-kms-key", "D", kms_env, keys_file(key_entry(KMS_ED, "ed25519", kms_pub, signer="kms")),
         {"offline": PASS, "lab": PASS, "receipt": PASS, "record": PASS},
         "control: a lab KMS key's pass (synthetic key and ARN): verify_offline exit 0")
    # D (added 2026-11-29): ONE DEFAULT ACCEPT SET. A verifier given no accepted signers accepts the signer kms alone,
    # on every surface that reads a signer (lab, offline, chain, and a library's key file read with its constructor's
    # default); a development key's record is then refused signer_not_accepted. A pass under a signer accepted beyond
    # the default (--accept-signer dev, --accept-signer any, or a library's set) whose key is not a lab KMS key is a lab
    # pass: exit 8 and lab_dev_key on a command line, and a library's lab flag (lab_dev_key in a row). The receipt
    # surface reads no signer (the registry of chapter 10 names none) and is not a row here.
    four = lambda answer: {s: answer for s in ("lab", "offline", "record", "chain")}
    accept = lambda *labels: [f for label in labels for f in ("--accept-signer", label)]
    by_accept = lambda *labels: {"lab": accept(*labels), "offline": ["--allow-classical-only"] + accept(*labels),
                                 "chain": accept(*labels)}
    lab_pass = ("pass", "lab_dev_key")
    dev_keys = keys_file(ed_entry())
    rows("d-default-dev-key", "D", base_env, dev_keys, four(("refuse", "signer_not_accepted")),
         "a development key's record given no accepted signers: the default set is kms alone",
         flags_by=by_accept())
    rows("d-accept-dev", "D", base_env, dev_keys, four(lab_pass),
         "the same with the development signer accepted (--accept-signer dev): a lab pass", flags_by=by_accept("dev"),
         options={"acceptSigners": ["dev"]})
    rows("d-accept-dev-and-kms", "D", base_env, dev_keys, four(lab_pass),
         "the same with dev and kms accepted: a lab pass", flags_by=by_accept("kms", "dev"),
         options={"acceptSigners": ["dev", "kms"]})
    rows("d-accept-kms-dev-key", "D", base_env, dev_keys, four(("refuse", "signer_not_accepted")),
         "a development key's record with kms alone accepted, named: refused", flags_by=by_accept("kms"),
         options={"acceptSigners": ["kms"]})
    rows("d-accept-any", "D", base_env, dev_keys, four(lab_pass),
         "a development key's record with every signer accepted (--accept-signer any; a library's set any): a lab "
         "pass", flags_by=by_accept("any"), options={"acceptSigners": "any"})
    absent = ed_entry()
    del absent["signer"]
    rows("d-accept-any-signer-absent", "D", base_env, keys_file(absent), four(lab_pass),
         "a key whose entry names no signer, every signer accepted: a lab pass (only kms is not lab)",
         flags_by=by_accept("any"), options={"acceptSigners": "any"})
    rows("d-default-signer-absent", "D", base_env, keys_file(absent), four(("refuse", "signer_not_accepted")),
         "a key whose entry names no signer, no accepted signers given: refused", flags_by=by_accept())
    rows("d-accept-any-and-dev", "D", base_env, dev_keys, {"lab": ("usage", None), "offline": ("usage", None),
                                                           "chain": ("usage", None)},
         "--accept-signer any beside a signer label: any is the whole set, so the call is malformed (usage)",
         flags_by=by_accept("any", "dev"))
    kms_keys = keys_file(key_entry(KMS_ED, "ed25519", kms_pub, signer="kms"))
    rows("d-default-kms-key", "D", kms_env, kms_keys,
         {"lab": ("pass", "lab_kms_key"), "offline": PASS, "record": PASS, "chain": PASS},
         "control: a lab KMS key's record given no accepted signers: a pass (lab-verify's is a lab pass, lab_kms_key)",
         flags_by=by_accept())
    rows("d-accept-dev-kms-key", "D", kms_env, kms_keys, four(("refuse", "signer_not_accepted")),
         "a lab KMS key's record with dev alone accepted: refused", flags_by=by_accept("dev"),
         options={"acceptSigners": ["dev"]})
    # D (added 2026-11-29, third round): A KMS PASS. A pass is a KMS pass (exit 0, no lab flag) only when the record's
    # signed signer is kms and every entry of the key file that holds its public key says signer kms; any other pass is
    # a lab pass (exit 8, lab_dev_key; lab-verify's lab_kms_key needs the same, else lab_dev_key).
    dev_entry_kms = ed_entry()
    dev_entry_kms["signer"] = "kms"
    rows("d-kms-entry-signed-dev", "D", base_env, keys_file(dev_entry_kms), four(lab_pass),
         "a development key's record (signed signer dev) whose key file entry says signer kms, no accepted signers "
         "given: a lab pass", flags_by=by_accept())
    rows("d-kms-entry-signed-dev-any", "D", base_env, keys_file(dev_entry_kms), four(lab_pass),
         "the same, every signer accepted: a lab pass", flags_by=by_accept("any"), options={"acceptSigners": "any"})
    two_ids = keys_file(key_entry(KMS_ED, "ed25519", kms_pub, signer="kms"),
                        key_entry("requisition_lab_ed25519_conformance_second_id", "ed25519", kms_pub))
    rows("d-kms-key-second-entry-dev", "D", kms_env, two_ids, four(lab_pass),
         "a lab KMS key's record (signed signer kms) whose public key the key file also holds under a second id with "
         "signer dev, every signer accepted: a lab pass", flags_by=by_accept("any"), options={"acceptSigners": "any"})
    rows("d-kms-key-second-entry-dev-accepted", "D", kms_env, two_ids, four(lab_pass),
         "the same with kms and dev accepted: a lab pass", flags_by=by_accept("kms", "dev"),
         options={"acceptSigners": ["dev", "kms"]})
    rows("d-kms-key-second-entry-dev-default", "D", kms_env, two_ids, four(("refuse", "signer_not_accepted")),
         "the same, no accepted signers given: refused (one public key has the standing of its strictest entry)",
         flags_by=by_accept())

    # Q: the post-quantum expectation and a stripped co-signature, on every surface
    def q_rows(ml_raw):
        ml_ok = key_entry(DEV_ML, "mldsa87", ml_raw)
        junk = key_entry(DEV_ML, "mldsa87", bytes(2592))
        pq = ("refuse", "pq_missing")
        rows("q-pq-expected-no-cosignature", "Q", base_env, keys_file(ed_entry(), ml_ok), five(*[pq] * 5),
             "an Ed25519-only record; the key file also holds an ML-DSA-87 entry",
             flags_by={"offline": [], "chain": []}, options={"allowClassicalOnly": False})
        rows("q-pq-expected-allow-classical", "Q", base_env, keys_file(ed_entry(), ml_ok), five(*[PASS] * 5),
             "control: the same with --allow-classical-only",
             flags_by={s: ["--allow-classical-only"] for s in ("receipt", "lab", "offline", "chain")})
        rows("q-pq-expected-junk-mldsa-key", "Q", base_env, keys_file(ed_entry(), junk), five(*[pq] * 5),
             "an Ed25519-only record; the key file also holds an ML-DSA-87 entry whose key is 2,592 zero bytes",
             flags_by={"offline": [], "chain": []}, options={"allowClassicalOnly": False})
        stripped = ed_record(cosign="signed")[0]
        st = ("refuse", "cosignature_stripped")
        rows("q-cosignature-stripped", "Q", stripped, keys_file(ed_entry()), five(*[st] * 5),
             "the signed cosign.status is signed and no co-signature is beside the record; no ML-DSA-87 entry",
             flags_by={s: ["--allow-classical-only"] for s in ("receipt", "lab", "offline", "chain")})
        rows("q-cosignature-stripped-pq-pinned", "Q", stripped, keys_file(ed_entry(), ml_ok), five(*[st] * 5),
             "the same, the key file holding an ML-DSA-87 entry", flags_by={"offline": [], "chain": []},
             options={"allowClassicalOnly": False})
        # Q3: a member cosignature that is present and is not a co-signature (an object whose signature, key_id,
        # signed_payload and receipt_hash are text) is no co-signature: the record is stripped, with or without an
        # ML-DSA-87 entry in the key file, on every surface (beside the envelope, and in an answer's {decision} form)
        half = {"key_id": DEV_ML, "signature": "AAAA"}
        for name, value in (("null", None), ("empty-text", ""), ("empty-object", {}), ("empty-list", []),
                            ("text", "AAAA"), ("number", 5), ("false", False), ("two-members", half),
                            ("signature-number", dict(half, signed_payload=stripped["signed_payload"],
                                                      receipt_hash=stripped["receipt_hash"], signature=5))):
            beside = dict(stripped, cosignature=value)
            rows("q-cosignature-%s-classical" % name, "Q", beside, keys_file(ed_entry()), five(*[st] * 5),
                 "the signed cosign.status is signed and the member cosignature beside the record is %s: no "
                 "co-signature; no ML-DSA-87 entry" % json.dumps(value),
                 flags_by={s: ["--allow-classical-only"] for s in ("receipt", "lab", "offline", "chain")})
            rows("q-cosignature-%s-pq-pinned" % name, "Q", beside, keys_file(ed_entry(), ml_ok), five(*[st] * 5),
                 "the same, the key file holding an ML-DSA-87 entry", flags_by={"offline": [], "chain": []},
                 options={"allowClassicalOnly": False})
            wrapped = {"decision": stripped, "cosignature": value}
            rows("q-cosignature-%s-answer-form" % name, "Q", wrapped, keys_file(ed_entry()),
                 {"offline": st, "record": st, "chain": st},
                 "an answer's {decision, cosignature} form whose cosignature is %s and whose decision's signed "
                 "cosign.status is signed: no co-signature" % json.dumps(value),
                 flags_by={s: ["--allow-classical-only"] for s in ("offline", "chain")})

        # Q4: the same values beside a record that announces no co-signature, under a key file that pins an ML-DSA-87
        # key: such a value carries no post-quantum signature, so the expectation is not met (pq_missing); lab-verify
        # does not answer "carried, not checked" (exit 7) for it
        for name, value in (("null", None), ("text", "AAAA"), ("two-members", half)):
            rows("q-cosignature-%s-unannounced-pq-pinned" % name, "Q", dict(base_env, cosignature=value),
                 keys_file(ed_entry(), ml_ok), five(*[pq] * 5),
                 "a record that announces no co-signature, the member cosignature beside it %s, under a key file that "
                 "holds an ML-DSA-87 entry: no post-quantum signature" % json.dumps(value),
                 flags_by={"offline": [], "chain": []}, options={"allowClassicalOnly": False})

        # Q7: the same values beside a record that announces no co-signature, under a key file with no ML-DSA-87 entry, in
        # an answer's {decision, cosignature} form and beside the bare envelope: the member is no co-signature (null,
        # empty or another type), so nothing is judged as one and the record passes as it does with no member, on every
        # surface that reads the form (the record format's rule wherever the member sits)
        for name, value in (("null", None), ("false", False), ("empty-text", ""), ("empty-object", {}),
                            ("empty-list", []), ("text", "AAAA"), ("number", 5), ("two-members", half),
                            ("signature-number", dict(half, signed_payload=base_env["signed_payload"],
                                                      receipt_hash=base_env["receipt_hash"], signature=5))):
            rows("q-cosignature-%s-unannounced-answer-form" % name, "Q", {"decision": base_env, "cosignature": value},
                 keys_file(ed_entry()), {"offline": PASS, "record": PASS, "chain": PASS},
                 "an answer's {decision, cosignature} form whose cosignature is %s and whose decision announces no "
                 "co-signature: no co-signature, a pass as with no member" % json.dumps(value),
                 flags_by={s: ["--allow-classical-only"] for s in ("offline", "chain")})
            rows("q-cosignature-%s-unannounced-classical" % name, "Q", dict(base_env, cosignature=value),
                 keys_file(ed_entry()), five(*[PASS] * 5),
                 "a record that announces no co-signature, the member cosignature beside it %s, under a key file with "
                 "no ML-DSA-87 entry: no co-signature, a pass as with no member" % json.dumps(value),
                 flags_by={s: ["--allow-classical-only"] for s in ("receipt", "lab", "offline", "chain")})

        # Q5: no refusal is lifted by a flag of a public command line. --cosignature-checked-by-caller, which a caller
        # once gave to say it checked the co-signature itself, is an argument no public verifier takes: a usage error
        # (exit 2), never a pass, on the receipt and lab surfaces, alone or beside --allow-classical-only (added
        # 2026-11-29)
        caller = "--cosignature-checked-by-caller"
        rows("q-caller-flag-stripped", "Q", stripped, keys_file(ed_entry()),
             {"receipt": ("usage", None), "lab": ("usage", None)},
             "a stripped record (signed cosign.status signed, no co-signature) given %s: the flag is no argument of a "
             "public verifier, so nothing is judged" % caller,
             flags_by={"receipt": ["--allow-classical-only", caller], "lab": ["--allow-classical-only", caller]})
        rows("q-caller-flag-stripped-alone", "Q", stripped, keys_file(ed_entry()),
             {"receipt": ("usage", None), "lab": ("usage", None)},
             "the same, the flag given alone", flags_by={"receipt": [caller], "lab": [caller]})
        rows("q-caller-flag-pq-pinned", "Q", base_env, keys_file(ed_entry(), ml_ok),
             {"receipt": ("usage", None), "lab": ("usage", None)},
             "an Ed25519-only record under a key file that holds an ML-DSA-87 entry, given %s: usage, never a pass "
             "without a post-quantum signature" % caller, flags_by={"receipt": [caller], "lab": [caller]})
        c.case("q-cosignature-stripped-act-hash-other-lab", "Q", "lab", "refuse", "lab_act_hash_mismatch",
               {"receipt": "record.json", "registry": "keys.json", "act_hash": "ab" * 48},
               ["--allow-classical-only"], files_of="q-cosignature-stripped",
               note="a stripped record given another act hash: lab-verify's own checks come before the stripped "
                    "co-signature, so the act hash is the answer")
        rows("q-caller-flag-control", "Q", stripped, keys_file(ed_entry()),
             {"receipt": st, "lab": st},
             "control: the stripped record with --allow-classical-only and no other flag is refused "
             "cosignature_stripped", flags_by={"receipt": ["--allow-classical-only"], "lab": ["--allow-classical-only"]})

        # Q6: THE ORDER. The stripped co-signature is the last refusal before the post-quantum expectation, after every
        # other check, never hiding one: lab-verify and verify_offline read the receipt verifier's cosignature_stripped
        # as "every earlier check held". So a stripped record that also fails an earlier check (its signature, its key's
        # standing or window, the key_id binding, the reading rule, the key file's form) answers that check's code on
        # every surface, never cosignature_stripped; each such row has a control twin, the same failure under a record
        # that announces no co-signature, with the same answer (added 2026-11-29)
        def order_rows(name, keys, answers, note, record_of):
            for twin, cosign in (("stripped", "signed"), ("control", "absent")):
                rows("q-order-%s-%s" % (twin, name), "Q", record_of(cosign), keys, answers,
                     ("%s; the signed cosign.status is signed and no co-signature is beside the record: the earlier "
                      "check answers, never cosignature_stripped" if twin == "stripped" else
                      "control: %s; the record announces no co-signature") % note,
                     flags_by={s: ["--allow-classical-only"] for s in ("receipt", "lab", "offline", "chain")})

        def resigned(cosign):
            env, _ = ed_record(cosign=cosign)
            return dict(env, signature=b64(ed_sign("lab-dev-ed25519", "bytes other than the signed payload")))

        def unread(cosign):
            text = text_of(signed_object(metadata(DEV_ED, cosign)))
            text = text.replace('"act_hash":', '"x":9007199254740992,"act_hash":', 1)
            return envelope(text, ed_sign("lab-dev-ed25519", text), DEV_ED)

        plain = lambda cosign: ed_record(cosign=cosign)[0]
        rule = lambda receipt_code, code: five(("refuse", receipt_code), *[("refuse", code)] * 4)
        order_rows("signature-invalid", keys_file(ed_entry()), five(*[("refuse", "signature_invalid")] * 5),
                   "the signature is a valid Ed25519 signature of other bytes", resigned)
        order_rows("key-revoked", keys_file(ed_entry(status="revoked")), rule("key_status_not_active", "key_revoked"),
                   "the record's key entry is revoked", plain)
        order_rows("key-compromised", keys_file(ed_entry(status="compromised", status_changed_at="2026-11-15T00:00:00Z")),
                   five(("refuse", None), *[("refuse", "key_revoked")] * 4),
                   "the record's key entry is compromised (the receipt verifier: exit 6, after a valid signature)", plain)
        order_rows("window-opens-later", keys_file(ed_entry(valid_from="2026-11-21T00:00:00Z")),
                   rule("signed_outside_key_validity", "key_not_valid_at_signing"),
                   "the record's key entry opens after the signed occurred_at", plain)
        order_rows("window-closed", keys_file(ed_entry(status="retired", valid_to="2026-11-10T00:00:00Z")),
                   rule("signed_outside_key_validity", "key_not_valid_at_signing"),
                   "the record's key entry was retired before the signed occurred_at", plain)
        order_rows("key-id-mismatch", keys_file(ed_entry()), five(*[("refuse", "key_id_mismatch")] * 5),
                   "the signed metadata.key_id is %s, the envelope's %s" % (ED_V1, DEV_ED),
                   lambda cosign: ed_record(cosign=cosign, extra={"key_id": ED_V1})[0])
        order_rows("payload-unreadable", keys_file(ed_entry()),
                   five(("refuse", "signed_occurred_at_unreadable"), ("refuse", "signed_occurred_at_unreadable"),
                        *[("refuse", "signed_payload_unreadable")] * 3),
                   "the signed bytes hold 9007199254740992 (outside the reading rule's +-(2^53-1)), validly signed",
                   unread)
        order_rows("key-file-malformed", keys_file(ed_entry(), None), five(*[("refuse", "key_file_malformed")] * 5),
                   "the key file's entries hold null beside the record's entry", plain)

    pending.append(lambda: q_rows(ml.public(ml_pub_ix)))

    def q_carried(signature):
        # a co-signature carried beside the record file: the receipt verifier and lab-verify check no ML-DSA-87
        # signature, so neither passes it where post-quantum is expected
        cos = {"key_id": DEV_ML, "receipt_hash": cos_env["receipt_hash"], "signature": b64(signature),
               "signed_payload": cos_text}
        case = "q-cosignature-carried"
        c.file(case, "record.json", dict(cos_env, cosignature=cos))
        c.file(case, "keys.json", keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))))
        c.case(case + "-receipt", "Q", "receipt", "refuse", "pq_missing", {"receipt": "record.json", "registry": "keys.json"},
               files_of=case, note="a valid ML-DSA-87 co-signature beside the record; the receipt verifier checks none")
        c.case(case + "-lab", "Q", "lab", "unchecked", "lab_signature_unchecked_mldsa87",
               {"receipt": "record.json", "registry": "keys.json", "act_hash": act_hash(ACT_TYPE, ARGS)},
               files_of=case, note="the same through lab-verify: not checked (exit 7), never a pass")

    cosig_later(cos_text, q_carried)

    # Q: ONE RECORD, ONE ANSWER (added 2026-12-03). A member "cosignature" beside the four fields of the record's own
    # envelope -- a bare record, or the envelope an answer's {decision} form holds -- is the record's co-signature when
    # it is a four-field envelope, judged as one beside the wrapped record is: a genuine one passes, a forged one and one
    # the signed bytes do not announce are refused cosignature_invalid. A co-signature inside the wrapped envelope and a
    # different one beside the wrapper are two: which one is meant is not read (usage where a record file is read,
    # cosignature_invalid on the chain), never one of them judged in silence; the same bytes in both are one, and a
    # member beside the wrapper that is no four-field envelope is none
    member_sigs = {}
    cosig_later(cos_text, lambda signature: member_sigs.__setitem__("announced", signature))
    cosig_later(base_text, lambda signature: member_sigs.__setitem__("unannounced", signature))

    def q_member():
        def cosig_of(env, text, signature):
            return {"key_id": DEV_ML, "receipt_hash": env["receipt_hash"], "signature": b64(signature),
                    "signed_payload": text}

        raw = bytearray(member_sigs["announced"])
        raw[200] ^= 1
        genuine = cosig_of(cos_env, cos_text, member_sigs["announced"])
        forged = cosig_of(cos_env, cos_text, bytes(raw))
        rider = cosig_of(base_env, base_text, member_sigs["unannounced"])
        keys = keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix)))
        lab_pass, invalid, usage = ("pass", "lab_dev_key"), ("refuse", "cosignature_invalid"), ("usage", None)
        for name, record, export_item, answers, note in (
                ("bare-genuine", dict(cos_env, cosignature=genuine), None, (lab_pass,) * 3,
                 "a valid ML-DSA-87 co-signature as the member cosignature beside a bare record's four fields, the "
                 "signed cosign.status signed: the record's co-signature"),
                ("bare-forged", dict(cos_env, cosignature=forged), None, (invalid,) * 3,
                 "the same, one bit of the co-signature's signature flipped: refused, never read as no co-signature"),
                ("bare-unannounced", dict(base_env, cosignature=rider), None, (invalid,) * 3,
                 "a valid ML-DSA-87 co-signature beside a bare record whose signed bytes announce none: refused"),
                ("wrapped-inner-genuine", {"decision": dict(cos_env, cosignature=genuine)}, None, (lab_pass,) * 3,
                 "an answer's {decision} form, the valid co-signature inside the decision's four fields and none "
                 "beside the wrapper: the record's co-signature"),
                ("wrapped-inner-forged", {"decision": dict(cos_env, cosignature=forged)}, None, (invalid,) * 3,
                 "the same, one bit of the co-signature's signature flipped: refused"),
                ("wrapped-inner-unannounced", {"decision": dict(base_env, cosignature=rider)}, None, (invalid,) * 3,
                 "a valid co-signature inside the decision's four fields, the signed bytes announcing none: refused"),
                ("wrapped-inner-and-beside-differ", {"decision": dict(cos_env, cosignature=forged),
                                                     "cosignature": genuine}, None, (usage, invalid, usage),
                 "a forged co-signature inside the decision's four fields, the genuine one beside the wrapper: two "
                 "co-signatures, which one is meant is not read"),
                ("wrapped-inner-and-beside-same", {"decision": dict(cos_env, cosignature=genuine),
                                                   "cosignature": genuine}, None, (lab_pass,) * 3,
                 "the genuine co-signature inside the decision's four fields and the same bytes beside the wrapper: "
                 "one co-signature"),
                ("wrapped-inner-beside-not-one", {"decision": dict(cos_env, cosignature=genuine), "cosignature": 5},
                 None, (lab_pass,) * 3,
                 "the genuine co-signature inside the decision's four fields, beside the wrapper a member that is no "
                 "four-field envelope (5): none, so one co-signature")):
            case = "q-member-" + name
            c.file(case, "record.json", record)
            c.file(case, "keys.json", keys)
            if "decision" in record:
                item = dict({"record": record["decision"]},
                            **({"cosignature": record["cosignature"]} if "cosignature" in record else {}))
            else:
                item = record
            c.file(case, "export.json", {"records": [item]})
            for surface, inputs, (answer, code) in zip(
                    ("offline", "chain", "record"),
                    ({"record": "record.json", "registry": "keys.json", "arguments": "@args", "act_type": ACT_TYPE},
                     {"export": "export.json", "registry": "keys.json"},
                     {"record": "record.json", "keys": "keys.json"}),
                    answers):
                c.case("%s-%s" % (case, surface), "Q", surface, answer, code, inputs, [], files_of=case,
                       options={"allowClassicalOnly": False}, note=note)

    pending.append(q_member)

    # D (added 2026-11-29): a lab KMS key's record co-signed by a development ML-DSA-87 key. The co-signing key is a key
    # that signed: given no accepted signers, its signer is not accepted (the co-signature is refused); accepted by name,
    # the pass is a lab pass, since a key that signed is not a lab KMS key
    kms_cos_md = metadata(KMS_ED, cosign="signed", extra={"signer": "kms", "kms_key_arn": "arn:aws:kms:us-east-1:"
                                                          "000000000000:key/00000000-0000-4000-8000-000000000001"})
    kms_cos_text = text_of(signed_object(kms_cos_md))
    kms_cos_env = envelope(kms_cos_text, ed_sign("lab-kms-ed25519", kms_cos_text), KMS_ED)

    def d_cosigned(signature):
        cos = {"key_id": DEV_ML, "receipt_hash": kms_cos_env["receipt_hash"], "signature": b64(signature),
               "signed_payload": kms_cos_text}
        keys = keys_file(key_entry(KMS_ED, "ed25519", kms_pub, signer="kms"),
                         key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix)))
        record = {"decision": kms_cos_env, "cosignature": cos}
        unchecked = ("unchecked", "lab_signature_unchecked_mldsa87")
        rows("d-kms-record-dev-cosignature-default", "D", record, keys,
             {"offline": ("refuse", "cosignature_invalid"), "record": ("refuse", "cosignature_invalid"),
              "chain": ("refuse", "cosignature_invalid")},
             "a lab KMS key's record co-signed by a development ML-DSA-87 key, no accepted signers given: the co-signing "
             "key's signer is not accepted", flags_by={"offline": [], "chain": []}, options={"allowClassicalOnly": False})
        rows("d-kms-record-dev-cosignature-accepted", "D", record, keys,
             {"offline": lab_pass, "record": lab_pass, "chain": lab_pass},
             "the same with kms and dev accepted: a lab pass, since the co-signing key is not a lab KMS key",
             flags_by={"offline": accept("kms", "dev"), "chain": accept("kms", "dev")},
             options={"allowClassicalOnly": False, "acceptSigners": ["dev", "kms"]})
        del unchecked

    cosig_later(kms_cos_text, d_cosigned)

    # =================================================================== V1 and CUT (added 2026-12-03)
    # V1: a record of version 1 (record format specification 3.5 and 7.5) on the receipt surface, judged under a floor;
    # CUT: a record of version 0 signed at or after the relying party's cutover instant (--pq-required-from). A row
    # whose verdict rests on checking an ML-DSA-87 signature has `needs`: a receipt verifier whose runtime cannot check
    # ML-DSA-87 answers that row usage, mldsa87_unavailable_in_runtime (nothing judged). No row is marked here: the marks
    # are DERIVED (tools/derive-needs.py, needs.json) from the reference verifier's own answers, and added in main().
    p384 = P384(noble_dir)
    at = "2026-12-01T00:00:00Z"
    ML1, ML2, EC1, EC2, ED1, SLH = ("corpus_v1_mldsa87_1", "corpus_v1_mldsa87_2", "corpus_v1_p384_1",
                                    "corpus_v1_p384_2", "corpus_v1_ed25519_1", "corpus_v1_slhdsa_1")
    ml1_ix, ml2_ix = ml.ask("v1-mldsa87-1", None), ml.ask("v1-mldsa87-2", None)
    ec1_ix, ec2_ix = p384.ask("v1-p384-1", None), p384.ask("v1-p384-2", None)

    def v1_text(occurred=OCCURRED, size=None):
        # a receipt_type of this corpus's own namespace: not a kind of the requisition. namespace, so the receipt
        # verifiers judge its signatures alone (the family and the authority group are class V1F's)
        obj = {"metadata": {"note": "a record of version 1 of the conformance corpus"}, "occurred_at": occurred,
               "receipt_type": "conformance.record.v1", "record_version": 1}
        if size is not None:
            obj["padding"] = ""
            obj["padding"] = "x" * (size - len(text_of(obj).encode("utf-8")))
        text = text_of(obj)
        assert size is None or len(text.encode("utf-8")) == size
        return text

    def v1_entry(key_id, algorithm, raw, status="active", valid_from="2026-11-01T00:00:00Z", sign_until=None,
                 verify_until=None, **extra):
        entry = {"algorithm": algorithm, "key_id": key_id, "public_key": b64(raw),
                 "public_key_fingerprint": hashlib.sha384(raw).hexdigest(), "signer": "dev",
                 "sign_until": sign_until, "status": status, "status_changed_at": valid_from,
                 "valid_from": valid_from, "verify_until": verify_until}
        entry.update(extra)
        return entry

    def v1_record(text, lines, **extra):
        record = {"receipt_hash": hashlib.sha384(text.encode("utf-8")).hexdigest(), "signatures": lines,
                  "signed_payload": text}
        record.update(extra)
        return record

    def line(key_id, algorithm, signature):
        return {"algorithm": algorithm, "key_id": key_id,
                "signature": signature if isinstance(signature, str) else b64(signature)}

    # every text a V1 row signs, and its signatures: asked now, resolved with the corpus's other signatures
    texts = {"base": v1_text(), "4096": v1_text(size=4096), "4097": v1_text(size=4097),
             "feb30": v1_text(occurred="2026-02-30T12:00:00Z"), "early": v1_text(occurred="2026-10-01T00:00:00Z"),
             "other": v1_text(occurred="2026-11-20T12:00:01Z")}
    ml_sig = {name: ml.ask("v1-mldsa87-1", t.encode("utf-8")) for name, t in texts.items()}
    ml_ctx = ml.ask("v1-mldsa87-1", texts["base"].encode("utf-8"), context=b"requisition")
    ml2_sig = ml.ask("v1-mldsa87-2", texts["base"].encode("utf-8"))
    ec_sig = {name: p384.ask("v1-p384-1", t.encode("utf-8")) for name, t in texts.items()}
    ec_der = p384.ask("v1-p384-1", texts["base"].encode("utf-8"), form="der")
    ec_256 = p384.ask("v1-p384-1", texts["base"].encode("utf-8"), digest="sha256")
    ec2_sig = p384.ask("v1-p384-2", texts["base"].encode("utf-8"))
    p384.resolve()
    _, ed1_pub = ed_key("v1-ed25519-1")

    def v1_rows():
        ml1, ml2 = ml.public(ml1_ix), ml.public(ml2_ix)
        ec1, ec2 = p384.public(ec1_ix), p384.public(ec2_ix)
        base = texts["base"]
        M = {name: line(ML1, "mldsa87", ml.signature(i)) for name, i in ml_sig.items()}
        P = {name: line(EC1, "ecdsa_p384", p384.signature(i)) for name, i in ec_sig.items()}
        e_ml1, e_ml2, e_ec1, e_ec2 = (v1_entry(ML1, "mldsa87", ml1), v1_entry(ML2, "mldsa87", ml2),
                                      v1_entry(EC1, "ecdsa_p384", ec1), v1_entry(EC2, "ecdsa_p384", ec2))
        both = keys_file(e_ml1, e_ec1)
        ec_raw = p384.signature(ec_sig["base"])
        r, s = int.from_bytes(ec_raw[:48], "big"), int.from_bytes(ec_raw[48:], "big")
        other_s = line(EC1, "ecdsa_p384", ec_raw[:48] + (P384_N - s).to_bytes(48, "big"))
        assert r and s

        def v1(case, expect, code, record, keys, floor="nss", flags=None, note="", files=None):
            c.file(case, "record.json", record)
            c.file(case, "keys.json", keys)
            inputs = {"receipt": "record.json", "registry": "keys.json"}
            for member, (name, content) in (files or {}).items():
                inputs[member] = c.file(case, name, content)
            given = (["--floor", floor] if floor is not None else []) + ["--at", at] + list(flags or [])
            c.case(case, "V1", "receipt", expect, code, inputs, given, note=note)

        # the floors and the AND rule
        v1("v1-nss-mldsa87-alone", "pass", None, v1_record(base, [M["base"]]), keys_file(e_ml1),
           note="nss: one ML-DSA-87 line that verifies decides alone")
        v1("v1-nss-both-lines", "pass", None, v1_record(base, [M["base"], P["base"]]), both,
           note="nss: an ECDSA P-384 line beside it is not looked at")
        v1("v1-nss-p384-invalid-not-looked-at", "pass", None, v1_record(base, [M["base"], P["other"]]), both,
           note="nss: an ECDSA P-384 line that does not verify is never looked at")
        v1("v1-nss-p384-alone", "refuse", "required_line_missing", v1_record(base, [P["base"]]), both,
           note="nss: an ECDSA P-384 line never stands in for the ML-DSA-87 line")
        v1("v1-nss-no-line", "refuse", "required_line_missing", v1_record(base, []), both, note="no line at all")
        v1("v1-commercial-both-lines", "pass", None, v1_record(base, [M["base"], P["base"]]), both,
           floor="commercial", note="commercial: both lines verify (AND)")
        v1("v1-commercial-both-lines-p384-first", "pass", None, v1_record(base, [P["base"], M["base"]]), both,
           floor="commercial", note="commercial: the order of the lines does not matter")
        v1("v1-commercial-p384-other-s", "pass", None, v1_record(base, [M["base"], other_s]), both,
           floor="commercial", note="commercial: the pair (r, n - s) verifies too: there is no low-S rule")
        v1("v1-commercial-mldsa87-alone", "refuse", "required_line_missing", v1_record(base, [M["base"]]), both,
           floor="commercial", note="commercial: the ML-DSA-87 line alone is not enough")
        v1("v1-commercial-p384-alone", "refuse", "required_line_missing", v1_record(base, [P["base"]]), both,
           floor="commercial", note="commercial: the ECDSA P-384 line alone is not enough")
        v1("v1-commercial-p384-invalid", "refuse", "signature_invalid", v1_record(base, [M["base"], P["other"]]),
           both, floor="commercial", note="commercial: an ECDSA P-384 line over other bytes")
        v1("v1-commercial-mldsa87-invalid", "refuse", "signature_invalid", v1_record(base, [M["other"], P["base"]]),
           both, floor="commercial", note="commercial: an ML-DSA-87 line over other bytes")
        v1("v1-commercial-allow-classical-only-lifts-nothing", "refuse", "required_line_missing",
           v1_record(base, [P["base"]]), both, floor="commercial", flags=["--allow-classical-only"],
           note="--allow-classical-only lifts nothing for a record of version 1")
        v1("v1-nss-allow-classical-only-pass", "pass", None, v1_record(base, [M["base"]]), keys_file(e_ml1),
           flags=["--allow-classical-only"], note="the flag changes no verdict of version 1")
        # the floor (the relying party's)
        v1("v1-floor-missing", "usage", "floor_missing", v1_record(base, [M["base"]]), keys_file(e_ml1), floor=None,
           note="no floor given: nothing is judged")
        v1("v1-floor-unknown", "usage", "floor_unknown", v1_record(base, [M["base"]]), keys_file(e_ml1),
           floor="other", note="a floor that is neither nss nor commercial")
        v1("v1-floor-case", "usage", "floor_unknown", v1_record(base, [M["base"]]), keys_file(e_ml1), floor="NSS",
           note="a floor is its exact name")
        # the envelope and its receipt hash
        v1("v1-envelope-signatures-object", "refuse", "envelope_malformed",
           v1_record(base, {"0": M["base"]}), keys_file(e_ml1), note="signatures is not a list")
        v1("v1-envelope-line-no-algorithm", "refuse", "envelope_malformed",
           v1_record(base, [{"key_id": ML1, "signature": M["base"]["signature"]}]), keys_file(e_ml1),
           note="a line without its algorithm")
        v1("v1-envelope-line-not-object", "refuse", "envelope_malformed", v1_record(base, [M["base"]["signature"]]),
           keys_file(e_ml1), note="a line that is not an object")
        v1("v1-envelope-v0-signature-member", "refuse", "envelope_malformed",
           v1_record(base, [M["base"]], signature=M["base"]["signature"], key_id=ML1), keys_file(e_ml1),
           note="a record of version 1 that also carries version 0's signature and key_id")
        v1("v1-envelope-payload-not-text", "refuse", "envelope_malformed",
           dict(v1_record(base, [M["base"]]), signed_payload={"occurred_at": OCCURRED}), keys_file(e_ml1),
           note="signed_payload is not text")
        v1("v1-receipt-hash-sha256", "refuse", "receipt_hash_mismatch",
           dict(v1_record(base, [M["base"]]), receipt_hash=hashlib.sha256(base.encode()).hexdigest()),
           keys_file(e_ml1), note="the receipt hash of version 1 is SHA-384; a SHA-256 one does not match")
        v1("v1-receipt-hash-upper-case", "refuse", "receipt_hash_mismatch",
           dict(v1_record(base, [M["base"]]), receipt_hash=hashlib.sha384(base.encode()).hexdigest().upper()),
           keys_file(e_ml1), note="the receipt hash is lower-case hex")
        v1("v1-entries-not-list", "refuse", "registry_missing_key", v1_record(base, [M["base"]]),
           {"entries": {"0": e_ml1}}, note="a key file whose entries is not a list")
        # the lines: named, unknown, mismatched, not of version 1
        v1("v1-line-key-not-named-ignored", "pass", None,
           v1_record(base, [line("corpus_v1_not_in_key_file", "slhdsa_shake_256f", b"\x01" * 64), M["base"]]),
           keys_file(e_ml1), note="a line under a key the key file does not name is not looked at, "
           "whatever its algorithm")
        v1("v1-line-algorithm-unknown-named", "refuse", "line_algorithm_unknown",
           v1_record(base, [line(SLH, "slhdsa_shake_256f", b"\x01" * 64), M["base"]]),
           keys_file(e_ml1, dict(v1_entry(SLH, "slhdsa_shake_256f", b"\x02" * 64))),
           note="a line of an algorithm the verifier does not know, under a key the key file names")
        v1("v1-line-algorithm-unknown-named-commercial", "refuse", "line_algorithm_unknown",
           v1_record(base, [M["base"], P["base"], line(SLH, "slhdsa_shake_256f", b"\x01" * 64)]),
           keys_file(e_ml1, e_ec1, v1_entry(SLH, "slhdsa_shake_256f", b"\x02" * 64)), floor="commercial",
           note="the same after two lines that verify")
        v1("v1-line-algorithm-mismatch", "refuse", "line_algorithm_mismatch",
           v1_record(base, [line(ML1, "ecdsa_p384", ec_raw)]), keys_file(e_ml1),
           note="a line that names ecdsa_p384 under an mldsa87 key")
        v1("v1-line-ed25519-key", "refuse", "key_algorithm_not_v1",
           v1_record(base, [line(ED1, "ed25519", ed_sign("v1-ed25519-1", base)), M["base"]]),
           keys_file(e_ml1, v1_entry(ED1, "ed25519", ed1_pub)), note="an Ed25519 key signs no record of version 1, "
           "whatever the floor")
        v1("v1-line-ed25519-key-commercial", "refuse", "key_algorithm_not_v1",
           v1_record(base, [line(ED1, "ed25519", ed_sign("v1-ed25519-1", base))]),
           keys_file(v1_entry(ED1, "ed25519", ed1_pub)), floor="commercial", note="the same on commercial")
        v1("v1-line-key-named-twice", "refuse", "registry_duplicate_key", v1_record(base, [M["base"]]),
           keys_file(e_ml1, e_ml1), note="the key file names the line's key_id twice")
        v1("v1-line-wrong-mldsa87-key", "refuse", "signature_invalid",
           v1_record(base, [line(ML2, "mldsa87", ml.signature(ml_sig["base"]))]), keys_file(e_ml2),
           note="an ML-DSA-87 line checked under another key")
        v1("v1-line-wrong-p384-key", "refuse", "signature_invalid",
           v1_record(base, [M["base"], line(EC2, "ecdsa_p384", ec_raw)]), keys_file(e_ml1, e_ec2),
           floor="commercial", note="an ECDSA P-384 line checked under another key")
        v1("v1-mldsa87-context", "refuse", "signature_invalid",
           v1_record(base, [line(ML1, "mldsa87", ml.signature(ml_ctx))]), keys_file(e_ml1),
           note="an ML-DSA-87 signature made with a context string: version 1 uses the empty context")
        v1("v1-p384-over-sha256", "refuse", "signature_invalid",
           v1_record(base, [M["base"], line(EC1, "ecdsa_p384", p384.signature(ec_256))]), both, floor="commercial",
           note="an ECDSA P-384 signature over SHA-256 of the bytes, not SHA-384")
        # the key rule of version 1
        for case, entry, code, note in (
                ("v1-key-revoked", dict(e_ml1, status="revoked"), "key_revoked", "status revoked"),
                ("v1-key-compromised", dict(e_ml1, status="compromised"), "key_revoked", "status compromised"),
                ("v1-key-example", dict(e_ml1, status="example"), "key_status_unusable",
                 "status example is no standing of version 1"),
                ("v1-key-retired-no-sign-until", dict(e_ml1, status="retired"), "key_status_unusable",
                 "a retired key with no sign_until"),
                ("v1-key-valid-from-30-february", dict(e_ml1, valid_from="2026-02-30T00:00:00Z"),
                 "key_window_unreadable", "a valid_from that names no real day"),
                ("v1-key-verify-until-without-sign-until", dict(e_ml1, verify_until="2027-01-01T00:00:00Z"),
                 "key_window_unreadable", "verify_until set while sign_until is null"),
                ("v1-key-verify-until-before-sign-until",
                 dict(e_ml1, sign_until="2026-12-01T00:00:00Z", verify_until="2026-11-30T00:00:00Z"),
                 "key_window_unreadable", "verify_until before sign_until"),
                ("v1-key-sign-until-reached", dict(e_ml1, sign_until=OCCURRED), "key_not_valid_at_signing",
                 "signed at sign_until: the signing window has ended"),
                ("v1-key-after-signing", dict(e_ml1, valid_from="2026-11-21T00:00:00Z"), "key_not_valid_at_signing",
                 "signed before valid_from"),
                ("v1-key-verification-ended",
                 dict(e_ml1, sign_until="2026-11-25T00:00:00Z", verify_until=at), "key_verification_ended",
                 "the instant of verification is verify_until: no signature of the key is accepted from then on")):
            v1(case, "refuse", code, v1_record(base, [M["base"]]), keys_file(entry), note=note)
        v1("v1-key-verification-not-yet-ended", "pass", None, v1_record(base, [M["base"]]),
           keys_file(dict(e_ml1, status="retired", sign_until="2026-11-25T00:00:00Z", verify_until="2026-12-01T00:00:01Z")),
           note="the instant of verification is --at, one second before verify_until: the key is still "
           "verified then, whatever the clock of the machine says")
        v1("v1-key-retired-in-window", "pass", None, v1_record(base, [M["base"]]),
           keys_file(dict(e_ml1, status="retired", sign_until="2026-11-25T00:00:00Z",
                          verify_until="2027-11-25T00:00:00Z")),
           note="a retired key signed inside its window and is still verified")
        v1("v1-key-signed-instant-unreadable", "refuse", "signed_instant_unreadable",
           v1_record(texts["feb30"], [M["feb30"]]), keys_file(e_ml1),
           note="a signed occurred_at that names no real day")
        v1("v1-key-two-ids-strictest", "refuse", "key_revoked", v1_record(base, [M["base"]]),
           keys_file(e_ml1, dict(e_ml1, key_id="corpus_v1_mldsa87_1_again", status="revoked")),
           note="one public key under two ids takes the strictest standing")
        v1("v1-key-p384-rule-on-commercial", "refuse", "key_revoked", v1_record(base, [M["base"], P["base"]]),
           keys_file(e_ml1, dict(e_ec1, status="revoked")), floor="commercial",
           note="commercial: the ECDSA P-384 key is judged by the key rule too")
        v1("v1-key-p384-rule-not-on-nss", "pass", None, v1_record(base, [M["base"], P["base"]]),
           keys_file(e_ml1, dict(e_ec1, status="revoked")),
           note="nss: the ECDSA P-384 line is not looked at, nor its key")
        # one public key under two ids: the key rule runs over every entry that holds the line's key, the strictest first
        v1("v1-key-two-ids-window", "refuse", "key_not_valid_at_signing", v1_record(base, [M["base"]]),
           keys_file(e_ml1, dict(e_ml1, key_id=ML1 + "_again", valid_from="2026-11-30T00:00:00Z",
                                 status_changed_at="2026-11-30T00:00:00Z")),
           note="one public key under two ids, the other id's window starting after the signed occurred_at")
        v1("v1-key-two-ids-p384-compromised-commercial", "refuse", "key_revoked",
           v1_record(base, [M["base"], P["base"]]),
           keys_file(e_ml1, e_ec1, dict(e_ec1, key_id=EC1 + "_again", status="compromised")), floor="commercial",
           note="commercial: the line's ECDSA P-384 key also under another id, compromised there")
        # a key_id that is the empty text names no key (as for version 0): the line is not looked at, and an entry
        # that carries it is not one the verifier reads
        v1("v1-line-key-id-empty", "refuse", "required_line_missing",
           v1_record(base, [line("", "mldsa87", ml.signature(ml_sig["base"]))]), keys_file(dict(e_ml1, key_id="")),
           note="the line's key_id and its key's key_id are the empty text: the line is not looked at")
        v1("v1-line-key-id-empty-unnamed", "refuse", "required_line_missing",
           v1_record(base, [line("", "mldsa87", ml.signature(ml_sig["base"]))]), keys_file(e_ml1),
           note="the line's key_id is the empty text, which names no key")
        v1("v1-key-file-entry-key-id-empty", "refuse", "key_file_malformed", v1_record(base, [M["base"]]),
           keys_file(e_ml1, dict(e_ml2, key_id="")),
           note="another entry whose key_id is the empty text: the key file is refused as a whole")
        # the key file is read by the reading rule: a member name twice in one object is not read
        repeated = json_text(keys_file(e_ml1)).replace('"status": "active"', '"status": "revoked",\n   "status": "active"')
        assert repeated.count('"status"') == 2
        v1("v1-key-file-repeated-member", "usage", None, v1_record(base, [M["base"]]), repeated,
           note="a key file with a member named twice in one object (status revoked, then active): not read")
        # the key file as a whole (added 2026-12-03): once the line's own entry has passed its checks, every
        # other entry is read (an object; key_id, algorithm and public_key_fingerprint text; public_key canonical
        # base64 whose SHA-384 is the fingerprint), else the key file is refused as a whole: no entry is dropped in
        # silence, so a compromised entry written in a form the verifier does not read never leaves its key's standing
        old = ML1 + "_old"
        wrapped = "\n".join(b64(ml1)[i:i + 76] for i in range(0, len(b64(ml1)), 76))
        no_key = {k: v for k, v in dict(e_ml1, key_id=old, status="compromised").items() if k != "public_key"}
        for case, other, note in (
                ("v1-key-file-compromised-wrapped", dict(e_ml1, key_id=old, status="compromised", public_key=wrapped),
                 "a compromised entry of the line's own key whose public_key is base64 wrapped at 76 columns"),
                ("v1-key-file-compromised-no-public-key", no_key,
                 "a compromised entry of the line's own key with its fingerprint and no public_key"),
                ("v1-key-file-entry-not-object", old, "an entry that is not an object"),
                ("v1-key-file-entry-key-id-not-text", dict(e_ml2, key_id=7), "an entry whose key_id is not text"),
                ("v1-key-file-entry-algorithm-not-text", dict(e_ml2, algorithm=None),
                 "an entry whose algorithm is not text"),
                ("v1-key-file-entry-fingerprint-sha256", dict(e_ml2, public_key_fingerprint=hashlib.sha256(ml2).hexdigest()),
                 "an entry of another key whose fingerprint is not the SHA-384 of its public_key")):
            v1(case, "refuse", "key_file_malformed", v1_record(base, [M["base"]]), keys_file(e_ml1, other),
               note=note + ": the key file is refused as a whole")
        # the raw form of the entry's algorithm is part of its form (ML-DSA-87: 2,592 bytes; ECDSA P-384:
        # 0x04 || X || Y of a point of the curve; Ed25519: 32 bytes); an entry of an algorithm the verifier does not
        # know is read no further. The same key in another encoding is not a form the verifier reads.
        ec1_compressed = p384.public(ec1_ix, compressed=True)
        ec1_hybrid = bytes([6 + (ec1[-1] & 1)]) + ec1[1:]
        ec1_spki = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200") + ec1
        ml1_spki = bytes.fromhex("30820a32300b060960864801650304031303820a2100") + ml1
        assert len(ml1_spki) == 2614 and len(ec1_spki) == 120
        for case, other, floor, note in (
                ("v1-key-file-p384-compromised-compressed", v1_entry(EC1 + "_old", "ecdsa_p384", ec1_compressed),
                 "commercial", "the line's own P-384 key, compromised, as a compressed point"),
                ("v1-key-file-p384-compromised-hybrid", v1_entry(EC1 + "_old", "ecdsa_p384", ec1_hybrid),
                 "commercial", "the line's own P-384 key, compromised, as a hybrid point (0x06 or 0x07)"),
                ("v1-key-file-p384-compromised-spki", v1_entry(EC1 + "_old", "ecdsa_p384", ec1_spki), "commercial",
                 "the line's own P-384 key, compromised, as a SubjectPublicKeyInfo"),
                ("v1-key-file-p384-compromised-spki-nss", v1_entry(EC1 + "_old", "ecdsa_p384", ec1_spki), "nss",
                 "the same on nss, where the P-384 line is not looked at"),
                ("v1-key-file-mldsa87-compromised-spki", v1_entry(old, "mldsa87", ml1_spki), "nss",
                 "the line's own ML-DSA-87 key, compromised, as a SubjectPublicKeyInfo (2,614 bytes)"),
                ("v1-key-file-ed25519-entry-33-bytes", v1_entry(ED1, "ed25519", ed1_pub + b"\x00"), "nss",
                 "an Ed25519 entry of 33 bytes"),
                ("v1-key-file-p384-entry-off-curve", v1_entry(EC2, "ecdsa_p384", ec2[:-1] + bytes([ec2[-1] ^ 1])),
                 "nss", "another key's P-384 entry of 97 bytes 0x04 || X || Y that is not a point of the curve")):
            v1(case, "refuse", "key_file_malformed", v1_record(base, [M["base"], P["base"]]),
               keys_file(e_ml1, e_ec1, dict(other, status="compromised")), floor=floor,
               note=note + ": not a form the verifier reads, so the key file is refused as a whole")
        v1("v1-key-file-other-entries-read", "pass", None, v1_record(base, [M["base"]]),
           keys_file(e_ml1, dict(e_ml2, status="compromised"), e_ec2, v1_entry(SLH, "slhdsa_shake_256f", b"\x02" * 64),
                     v1_entry(ED1, "ed25519", ed1_pub)),
           note="every other entry is read: another key's compromised entry, a P-384 key and an Ed25519 key "
           "in their raw forms, and an entry of an algorithm the verifier does not know (read no further)")
        # the public key, the signature, the bound
        v1("v1-key-fingerprint-sha256", "refuse", "key_fingerprint_mismatch", v1_record(base, [M["base"]]),
           keys_file(dict(e_ml1, public_key_fingerprint=hashlib.sha256(ml1).hexdigest())),
           note="the fingerprint of a key of version 1 is SHA-384; a SHA-256 one does not match")
        v1("v1-key-mldsa87-short", "refuse", "public_key_malformed", v1_record(base, [M["base"]]),
           keys_file(v1_entry(ML1, "mldsa87", ml1[:-1])), note="an ML-DSA-87 key of 2,591 bytes")
        # the P-384 line first: its own entry is judged before the ML-DSA-87 line's key file check would refuse the file
        v1("v1-key-p384-compressed", "refuse", "public_key_malformed", v1_record(base, [P["base"], M["base"]]),
           keys_file(e_ml1, v1_entry(EC1, "ecdsa_p384", p384.public(ec1_ix, compressed=True))), floor="commercial",
           note="a P-384 key as a compressed point (OpenSSL takes it; version 1 does not)")
        x_is_p = b"\x04" + (2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1).to_bytes(48, "big") + ec1[49:]
        v1("v1-key-p384-x-is-p", "refuse", "public_key_malformed", v1_record(base, [P["base"], M["base"]]),
           keys_file(e_ml1, v1_entry(EC1, "ecdsa_p384", x_is_p)), floor="commercial",
           note="a P-384 key whose X is p")
        v1("v1-key-p384-off-curve", "refuse", "public_key_malformed", v1_record(base, [P["base"], M["base"]]),
           keys_file(e_ml1, v1_entry(EC1, "ecdsa_p384", ec1[:-1] + bytes([ec1[-1] ^ 1]))), floor="commercial",
           note="a P-384 key that is not a point of the curve")
        v1("v1-signature-mldsa87-short", "refuse", "signature_malformed",
           v1_record(base, [line(ML1, "mldsa87", ml.signature(ml_sig["base"])[:-1])]), keys_file(e_ml1),
           note="an ML-DSA-87 signature of 4,626 bytes")
        v1("v1-signature-p384-der", "refuse", "signature_malformed",
           v1_record(base, [M["base"], line(EC1, "ecdsa_p384", p384.signature(ec_der))]), both, floor="commercial",
           note="an ECDSA P-384 signature in DER")
        v1("v1-signature-p384-r-zero", "refuse", "signature_malformed",
           v1_record(base, [M["base"], line(EC1, "ecdsa_p384", bytes(48) + ec_raw[48:])]), both, floor="commercial",
           note="r = 0")
        v1("v1-signature-p384-s-is-n", "refuse", "signature_malformed",
           v1_record(base, [M["base"], line(EC1, "ecdsa_p384", ec_raw[:48] + P384_N.to_bytes(48, "big"))]), both,
           floor="commercial", note="s = n")
        v1("v1-signature-not-canonical-base64", "refuse", "signature_malformed",
           v1_record(base, [line(ML1, "mldsa87", noncanonical_spellings(ml.signature(ml_sig["base"]))[0])]),
           keys_file(e_ml1), note="a base64 spelling of the signature that is not the canonical one")
        v1("v1-bound-4096", "pass", None, v1_record(texts["4096"], [M["4096"], P["4096"]]), both,
           floor="commercial", note="signed bytes of exactly 4,096 bytes")
        v1("v1-bound-4097", "refuse", "signed_bytes_over_bound", v1_record(texts["4097"], [M["4097"]]),
           keys_file(e_ml1), note="signed bytes of 4,097 bytes, whose ML-DSA-87 signature is valid")
        v1("v1-bound-4097-p384", "refuse", "signed_bytes_over_bound",
           v1_record(texts["4097"], [P["4097"]]), keys_file(e_ec1), floor="commercial",
           note="the same bound for an ECDSA P-384 line")
        v1("v1-signed-before-key", "refuse", "key_not_valid_at_signing", v1_record(texts["early"], [M["early"]]),
           keys_file(e_ml1), note="the signed occurred_at is before the key's valid_from")
        v1("v1-checkpoint-flags", "usage", None, v1_record(base, [M["base"]]), keys_file(e_ml1),
           files={"checkpoint": ("checkpoint.txt", "not read\n"), "inclusion_proof": ("proof.json", {"not": "read"}),
                  "witness_policy": ("policy.txt", "not read\n")},
           note="the log checkpoint is checked for a record of version 0 only: its files given with one of version 1 "
                "are a usage error, read or not")

    pending.append(v1_rows)

    # CUT: a record of version 0 at and after the cutover instant
    cut_env, cut_text = ed_record(cosign="signed")
    plain_env, _ = ed_record()

    def cut_rows(signature, forged):
        ml_entry = key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))
        cos = {"key_id": DEV_ML, "receipt_hash": cut_env["receipt_hash"], "signature": b64(signature),
               "signed_payload": cut_text}
        cosigned = dict(cut_env, cosignature=cos)
        both_keys, ed_only = keys_file(ed_entry(), ml_entry), keys_file(ed_entry())

        def cut(case, expect, code, record, keys, cutover, flags=(), note=""):
            c.file(case, "record.json", record)
            c.file(case, "keys.json", keys)
            c.case(case, "CUT", "receipt", expect, code, {"receipt": "record.json", "registry": "keys.json"},
                   (["--pq-required-from", cutover] if cutover else []) + list(flags), note=note)

        cut("cut-cosigned-after", "pass", None, cosigned, both_keys, "2026-11-01T00:00:00Z",
            note="signed after the cutover with an ML-DSA-87 co-signature that verifies")
        cut("cut-cosigned-after-allow-classical-only", "pass", None, cosigned, both_keys, "2026-11-01T00:00:00Z",
           flags=["--allow-classical-only"], note="the same with the flag")
        cut("cut-cosigned-at-the-instant", "pass", None, cosigned, both_keys, OCCURRED,
            note="signed at the cutover instant itself, co-signed")
        cut("cut-ed25519-only-after", "refuse", "pq_missing", plain_env, ed_only, "2026-11-01T00:00:00Z",
            note="an Ed25519-only record signed after the cutover")
        cut("cut-ed25519-only-after-allow-classical-only", "refuse", "pq_missing", plain_env, ed_only,
            "2026-11-01T00:00:00Z", flags=["--allow-classical-only"], note="--allow-classical-only does not lift it")
        cut("cut-ed25519-only-at-the-instant", "refuse", "pq_missing", plain_env, ed_only, OCCURRED,
            note="signed at the cutover instant itself: at or after it")
        cut("cut-ed25519-only-before", "pass", None, plain_env, ed_only, "2026-11-20T12:00:01Z",
            note="signed before the cutover: judged as before")
        cut("cut-forged-cosignature-after", "refuse", "pq_missing", dict(cosigned, cosignature=dict(
            cos, signature=b64(forged))), both_keys, "2026-11-01T00:00:00Z",
            note="a co-signature over other bytes after the cutover establishes nothing")
        cut("cut-forged-cosignature-before", "pass", None, dict(cosigned, cosignature=dict(
            cos, signature=b64(forged))), both_keys, "2026-11-20T12:00:01Z", flags=["--allow-classical-only"],
            note="before the cutover the record is judged as before (the co-signature is not checked here)")
        cut("cut-cosigning-key-not-named", "refuse", "pq_missing", cosigned, keys_file(ed_entry()),
            "2026-11-01T00:00:00Z", note="the co-signature's key is not in the key file")
        cut("cut-cosigning-key-retired-before", "refuse", "pq_missing", cosigned,
            keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix), status="retired",
                                            valid_to="2026-11-10T00:00:00Z")),
            "2026-11-01T00:00:00Z", note="the co-signing key's window ended before the record was signed")
        cut("cut-cosignature-other-bytes", "refuse", "pq_missing", dict(cosigned, cosignature=dict(
            cos, signed_payload=cut_text + " ")), both_keys, "2026-11-01T00:00:00Z",
            note="a co-signature that does not cover the record's own signed bytes")
        cut("cut-instant-unreadable", "usage", None, plain_env, ed_only, "2026-11-01",
            note="a cutover instant that is not of the accepted form")
        cut("cut-instant-30-february", "usage", None, plain_env, ed_only, "2026-02-30T00:00:00Z",
            note="a cutover instant that names no real day")

    # a record that does not announce a co-signature in its signed metadata, with one beside it that verifies
    quiet_env, quiet_text = ed_record(cosign="absent", extra={"note": "no co-signature announced"})

    def cut_quiet_rows(signature):
        cos = {"key_id": DEV_ML, "receipt_hash": quiet_env["receipt_hash"], "signature": b64(signature),
               "signed_payload": quiet_text}
        case = "cut-cosignature-not-announced"
        c.file(case, "record.json", dict(quiet_env, cosignature=cos))
        c.file(case, "keys.json", keys_file(ed_entry(), key_entry(DEV_ML, "mldsa87", ml.public(ml_pub_ix))))
        c.case(case, "CUT", "receipt", "refuse", "pq_missing", {"receipt": "record.json", "registry": "keys.json"},
               ["--pq-required-from", "2026-11-01T00:00:00Z"],
               note="a co-signature that verifies, beside a record whose signed metadata.cosign does not name it: the "
                    "signed bytes do not bind which key co-signs, so none is established")

    cosig_later(quiet_text, lambda signature: pending.append(lambda: cut_quiet_rows(signature)))
    forged_ix = ml.ask("lab-dev-mldsa87", (cut_text + "x").encode("utf-8"))
    cosig_later(cut_text, lambda signature: pending.append(lambda: cut_rows(signature, ml.signature(forged_ix))))

    ml.resolve()
    for callback in pending:
        callback()
    # the shared arguments files
    c.files["cases/args.json"] = json_text(ARGS).encode()
    other = json.loads(json.dumps(ARGS))
    other["args"]["amount_minor"] = 1251
    c.files["cases/args-other.json"] = json_text(other).encode()
    # an export of one record, for the chain surface: written beside the record it is made from
    for row in c.rows:
        for name, value in list(row["inputs"].items()):
            if isinstance(value, str) and value.startswith("@export:"):
                folder = row.get("files_of", row["id"])
                source = json.loads(c.files["cases/%s/%s" % (folder, value[8:])])
                if "decision" in source:
                    item = {"record": source["decision"], "cosignature": source.get("cosignature")}
                else:
                    item = {"record": {k: source[k] for k in ("key_id", "receipt_hash", "signature", "signed_payload")
                                       if k in source}}
                c.files["cases/%s/export.json" % folder] = json_text({"records": [item]}).encode()
                row["inputs"][name] = "export.json"
    # the chain verifier takes --allow-classical-only only where it lifts something: a key file with no ML-DSA entry
    for row in c.rows:
        if row["surface"] == "chain" and "--allow-classical-only" in row["flags"]:
            folder = row.get("files_of", row["id"])
            keys = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["registry"])])
            if not any(isinstance(e, dict) and "dsa" in str(e.get("algorithm", "")).lower() for e in keys["entries"]):
                row["flags"].remove("--allow-classical-only")
    # Q: the post-quantum expectation holds on the receipt and lab surfaces too (added 2026-11-29): a pass
    # there under a key file that holds an mldsa87 entry is a pass only with --allow-classical-only, as elsewhere
    for row in c.rows:
        # a record of version 1 (V1) takes no such flag, and the CUT rows say their own
        if row["surface"] in ("receipt", "lab") and row["expect"]["answer"] == "pass" and row["class"] not in ("V1", "CUT"):
            folder = row.get("files_of", row["id"])
            try:
                keys = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["registry"])])
            except ValueError:
                continue
            entries = keys.get("entries") if isinstance(keys, dict) else None
            if (isinstance(entries, list) and any(isinstance(e, dict) and e.get("algorithm") == "mldsa87" for e in entries)
                    and "--allow-classical-only" not in row["flags"]):
                row["flags"].append("--allow-classical-only")
    # D: a pass of verify_offline names lab_dev_key (exit 8) unless every key that signed the record is a lab KMS key
    for row in c.rows:
        if row["surface"] == "offline" and row["expect"]["answer"] == "pass" and row["expect"]["code"] is None:
            folder = row.get("files_of", row["id"])
            record = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["record"])])
            keys = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["registry"])])
            env = record.get("decision", record.get("statement", record.get("record", record)))
            md = json.loads(env["signed_payload"])["metadata"]
            by_id = {e.get("key_id"): e for e in keys["entries"] if isinstance(e, dict)}
            kms = md.get("signer") == "kms" and by_id.get(env["key_id"], {}).get("signer") == "kms"
            if "cosignature" in record:
                kms = kms and by_id.get(record["cosignature"].get("key_id"), {}).get("signer") == "kms"
            if not kms:
                row["expect"]["code"] = "lab_dev_key"
    # D: ONE DEFAULT ACCEPT SET (added 2026-11-29). Every row of a surface that reads a signer but the D rows, which say
    # their own, accepts every signer, explicitly (--accept-signer any; a library's set "any"), as each verifier did by
    # default before: the row keeps what it tests. A pass on the chain and record surfaces is then a lab pass
    # (lab_dev_key) unless every key that signed is a lab KMS key (signer kms), as verify_offline's already is.
    for row in c.rows:
        if row["class"] == "D" or row["surface"] not in ("lab", "offline", "chain", "record"):
            continue
        if row["surface"] == "record":
            row["options"] = dict(row.get("options") or {}, acceptSigners="any")
        elif "--accept-signer" not in row["flags"]:
            row["flags"] = row["flags"] + ["--accept-signer", "any"]
        if row["surface"] in ("chain", "record") and row["expect"]["answer"] == "pass" and row["expect"]["code"] is None:
            folder = row.get("files_of", row["id"])
            keys = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["registry" if row["surface"] == "chain" else "keys"])])
            by_id = {e.get("key_id"): e for e in keys["entries"] if isinstance(e, dict)}
            if row["surface"] == "chain":
                items = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["export"])])["records"]
            else:
                source = json.loads(c.files["cases/%s/%s" % (folder, row["inputs"]["record"])])
                items = [{"record": source["decision"], "cosignature": source.get("cosignature")}
                         if "decision" in source else {"record": source}]
            signing = [item["record"]["key_id"] for item in items]
            # a co-signature is a four-field envelope of text members; any other member is none (it signs nothing)
            signing += [item["cosignature"]["key_id"] for item in items if isinstance(item.get("cosignature"), dict)
                        and all(isinstance(item["cosignature"].get(k), str)
                                for k in ("signature", "key_id", "signed_payload", "receipt_hash"))]
            if any(by_id.get(key_id, {}).get("signer") != "kms" for key_id in signing):
                row["expect"]["code"] = "lab_dev_key"
    for row in c.rows:
        row["profile"] = "evaluation-lab"
    c.rows.sort(key=lambda r: r["id"])
    ids = [r["id"] for r in c.rows]
    assert len(ids) == len(set(ids)), "duplicate case id"
    return c


# ------------------------------------------------------------------------------------------- the code table
# ONE table of every code a verifier of this corpus prints (verdict_code lines, library codes). A row: the code, the
# checkers whose own source names it, and one line of meaning. Checkers: receipt (verify_receipt.py and the Elixir
# receipt verifier, the Hex package), lab (lab-verify), offline (verify_offline.py), chain
# (verify_chain.py), aws_lib (the requisition_aws gate and key file: RecordInvalid.code, KeyError_.code, the key
# check's reason), ts_lib (requisition-ts verifyRecord codes, KeyFileError.code, the key check's reason).
# THE lab_ RULE. A code that starts with lab_ is lab-verify's own and no other checker names one, except
# verify_offline, which passes lab-verify's answer on as lab-verify printed it (and names lab-verify's pass codes to
# accept them), lab_dev_key, the one code of a lab pass, which verify_offline and verify_chain print for their own, and
# the two rules every reader of a record of version 1 holds alike (lab_record_family_unsupported: of a kind, schema or
# profile the reader does not read; lab_authority_group_inconsistent: the authority group the record states is not the
# record format's), which the receipt verifiers, verify_chain and requisition-ts print under lab-verify's name, so one
# record gets one code from every reader. lab_X means the same as the row X (`same_as`), except where chapter 4 of the specification fixed
# another name (`same_as` says which row, `note` why). A lab_ code with `same_as` null is lab-verify's alone.
# lab-verify passes verify_receipt's refusals on unprefixed (the Ed25519 path, and a key id the key file does not
# name once). `pass`: the code is an answer that is not a refusal.
# A usage error that names the form of an input it read (the key file, the record file) ends with the code of that
# form (key_algorithm_unknown, registry_duplicate_key, key_config_invalid, key_not_prime_order, record_form_ambiguous);
# an input that is not read, and a malformed call, carry no code.
# The Elixir receipt verifier's usage answer ed25519_unavailable_in_runtime says its runtime refuses Ed25519 (an
# Erlang/OTP whose OpenSSL runs in FIPS mode; added 2026-11-29): no row runs it, as a runner's runtime is no row's input.
R, L, O, CH, A, T = "receipt", "lab", "offline", "chain", "aws_lib", "ts_lib"
CODES = [
    # (code, printed_by, same_as, meaning)
    ("registry_not_supplied", [R], None, "no key registry was supplied"),
    ("registry_missing_key", [R, CH, A, T], None, "the key file does not name the record's key_id"),
    ("registry_duplicate_key", [R, CH, A, T], None, "the key file names the key_id more than once"),
    ("key_status_not_active", [R], None,
     "the registry entry's status is not active or retired, or is retired with no valid_to (chapter 10)"),
    ("key_is_example", [R], None, "the registry entry is an example key"),
    ("key_fingerprint_mismatch", [R, O, CH, A, T], None,
     "the entry's public_key_fingerprint is absent or not the SHA-256 of its canonical public_key bytes (a key of a "
     "record of version 1: not the SHA-384)"),
    ("key_public_key_malformed", [R, O, A, T], None, "the entry's public key is not canonical base64 of the right length"),
    ("key_not_prime_order", [CH, A, T], None, "the Ed25519 public key is not a canonical prime-order point"),
    ("key_valid_from_unusable", [R], None, "the registry entry's valid_from is absent or not an instant"),
    ("key_valid_to_unreadable", [R], None, "the registry entry's valid_to is not an instant"),
    ("key_algorithm_unknown", [R, O, CH, A, T], None, "a key file entry's algorithm is neither ed25519 nor mldsa87"),
    ("key_file_malformed", [R, CH, A, T], None,
     "an entry of the key file other than the record's fails its own form (an object, a text key_id, a canonical key "
     "of the algorithm's length, its fingerprint, a readable window): the key file is refused as a whole"),
    ("key_file_unreadable", [A, T], None, "the key file is not read (library)"),
    ("ed25519_unavailable_in_runtime", [R], None,
     "usage: the runtime refuses Ed25519 (an Erlang/OTP whose OpenSSL runs in FIPS mode): nothing was judged (the "
     "Elixir receipt verifier; the Python one never answers it)"),
    ("key_config_invalid", [A, T], None, "the key configuration (accepted signers, maximum age) is not usable"),
    ("verifier_unavailable", [A], None, "the code that checks the signature is not available"),
    ("key_revoked", [R, O, CH, A, T], None, "the key rule: the entry is revoked"),
    ("key_status_unusable", [R, O, CH, A, T], None, "the key rule: the status is neither active nor retired, or retired with no valid_to"),
    ("key_window_unreadable", [R, O, CH, A, T], None, "the key rule: the entry's window is not read"),
    ("signed_instant_unreadable", [R, O, CH, A, T], None, "the key rule: the signed occurred_at is absent or not of instant form"),
    ("key_not_valid_at_signing", [R, O, CH, A, T], None, "the key rule: the signed occurred_at is outside the key's window"),
    ("signer_not_accepted", [O, CH, A, T], None, "the key rule: the signed signer is not one the relying party accepts"),
    ("signed_occurred_at_unreadable", [R], None, "the signed occurred_at has the form of an instant and is not one"),
    ("signed_outside_key_validity", [R], None, "the signed occurred_at is outside the registry entry's window"),
    ("receipt_hash_missing", [R, O], None, "the record has no receipt_hash, or one that is not text"),
    ("key_id_mismatch", [R, CH, A, T], None,
     "the envelope's key_id is not the key_id the signed metadata names"),
    ("receipt_hash_mismatch", [R, O, CH, A, T], None,
     "receipt_hash is not the SHA-256 of signed_payload (a record of version 1: not the SHA-384)"),
    ("displayed_field_mismatch", [R, CH, A, T], None, "a displayed member differs from the signed member of its name"),
    ("signature_malformed", [R, O, CH, A, T], None, "the signature is not canonical base64 of the algorithm's length"),
    ("signature_invalid", [R, O, CH, A, T], None, "the signature does not verify under the key"),
    ("signed_payload_unreadable", [O, CH, A, T], None,
     "the signed bytes are not read by the reading rule as a JSON object (the offline check, the chain check and the "
     "libraries answer this; on such a record signed with Ed25519 the receipt verifiers read the signed bytes for "
     "occurred_at before they check its signature and answer signed_occurred_at_unreadable, which lab-verify passes "
     "through)"),
    ("signed_metadata_missing", [R, CH, A, T], None, "the signed bytes carry no metadata object"),
    ("record_malformed", [A, T], None, "the record is not a four-field envelope"),
    ("record_form_ambiguous", [O, A, T], None, "the record file holds more than one record form (usage)"),
    ("act_hash_mismatch", [O, A, T], None, "the record does not bind the expected act"),
    ("act_hash_alg_unknown", [O], None, "the record's act_hash_alg is not a label the verifier derives under"),
    ("receipt_type_unexpected", [O, A], None, "the signed receipt_type is not the expected one"),
    ("statement_id_mismatch", [O, A], None, "the signed statement_id is not the expected statement's receipt_hash"),
    ("exec_not_after_absent", [A], None, "an allow carries no signed exec_not_after"),
    ("chain_position_absent", [A], None, "the signed record carries no chain position"),
    ("key_file_absent", [A], None, "no pinned key file: an unverified record is never remembered"),
    ("pq_missing", [R, O, CH, A, T], None, "post-quantum is expected and no valid ML-DSA-87 signature covers the record"),
    ("cosignature_malformed", [O, CH, A, T], None, "the co-signature has no canonical bytes of an ML-DSA-87 signature"),
    ("cosignature_invalid", [O, CH, A, T], None, "the co-signature does not cover the record's bytes or does not verify"),
    ("cosignature_stripped", [R, O, CH, A, T], None, "the signed cosign.status is signed and no co-signature came"),
    # a record of version 1 (signature lines under a floor) and the cutover instant (added 2026-12-03): the receipt
    # verifiers alone; the key rule's codes above name the receipt verifier too
    ("floor_missing", [R, CH], None, "usage: a record of version 1 given with no --floor: nothing was judged"),
    ("floor_unknown", [R, CH], None, "usage: the --floor given is neither nss nor commercial: nothing was judged"),
    ("mldsa87_unavailable_in_runtime", [R], None,
     "usage: the verdict needs an ML-DSA-87 signature checked and this runtime cannot check one (the Elixir receipt "
     "verifier on an Erlang/OTP without ML-DSA-87; the Python one when its pinned ML-DSA file is absent or changed): "
     "nothing was judged"),
    ("envelope_malformed", [R, CH, T], None,
     "a record of version 1 whose envelope is not of its form: exactly signed_payload (text), receipt_hash (text) and "
     "signatures (a list of lines each with a text key_id, algorithm and signature); the envelope is closed, so any "
     "other member beside the three (a displayed verdict, kind, status or sequence, a co-signature, a note, a member "
     "signature or key_id of version 0) refuses it"),
    ("line_algorithm_unknown", [R, CH, T], None,
     "a signature line under a key the key file names carries an algorithm the verifier does not know"),
    ("line_algorithm_mismatch", [R, CH, T], None, "a signature line's algorithm is not the algorithm of the key it names"),
    ("key_algorithm_not_v1", [R, CH, T], None, "a signature line names an Ed25519 key: no Ed25519 key signs a record of version 1"),
    ("key_verification_ended", [R, CH, T], None,
     "the key rule of version 1: the instant of verification is at or after the key's verify_until"),
    ("public_key_malformed", [R, CH, T], None,
     "a key of version 1 is not of its algorithm's form (ML-DSA-87: 2,592 bytes; ECDSA P-384: the 97 bytes 0x04 || X "
     "|| Y of a point on the curve)"),
    ("signed_bytes_over_bound", [R, CH, T], None, "the signed bytes of a record of version 1 are over 4,096 bytes"),
    ("required_line_missing", [R, CH, T], None,
     "the floor's required lines are not all present and valid (nss: ML-DSA-87; commercial: ML-DSA-87 and ECDSA P-384)"),
    ("checkpoint_not_established", [O], None, "lab-verify passed without saying every log checkpoint check held"),
    ("inner_answer_unexpected", [O], None, "lab-verify answered a pass code with another exit status, or with no code"),
    ("link_broken", [CH], None, "a row's signed previous_hash is not the hash of the row before it (its signed bytes' SHA-256 for a row of version 0, their SHA-384 for a row of version 1)"),
    ("record_version_downgrade", [CH], None, "a record of version 0 in a chain after its first record of version 1: a chain never goes back from version 1"),
    ("occurred_at_backwards", [CH], None, "a record of version 1 whose signed occurred_at is before the signed occurred_at of the row it follows"),
    ("seat_record_version_0", [CH], None, "a record of version 1 whose seat (its signed approval_records) is an approval of version 0, or an approval whose key the chain enrols under version 0 only: no record of version 0 counts as a seat of version 1"),
    ("seat_record_absent", [CH], None, "a record of version 1 whose seat is not a valid approval of version 1 of the chain before it, or an approval whose key no valid enrolment of the chain before it holds, or whose seats are not as many as its signed approval_rule requires"),
    ("seat_record_shared", [CH], None, "a record of version 1 two of whose seats name one approval, or approvals that rest on one key (one passkey record, public key digest or credential digest) or are given by one approver"),
    ("seat_record_unbound", [CH], None, "a record of version 1 whose seat is not bound to it: the approval's signed act_hash and act_hash_alg, its act_id (the record's approval_request_id), its event_type (approved for the first seat, coapproved for each later one), its principal_id (the record's sanctioner of that seat, never its requester's user_id), its seat_index and seats_required, its window (issued_at to expires_at, holding the statement's iat), or the enrolment of its passkey (the same principal_id)"),
    ("authority_group_mismatch", [CH], None, "an allow decision of version 1 whose authority group (approval_rule, authority_basis, requester, sanctioners, approval_records, approver_authenticators, hands) is not the one the statement its statement_id names signs, or whose statement_id names no valid statement of version 1 of the chain before it"),
    ("sequence_gap", [CH], None, "a sequence is missing between two rows"),
    ("sequence_duplicate", [CH], None, "two rows at one sequence"),
    ("export_not_from_genesis", [CH], None, "the first row is not sequence 1 with previous_hash null"),
    ("held_record_differs", [CH], None, "the export's record at a held record's position is another one, or none"),
    ("export_short", [CH], None, "the export ends before a held record's sequence"),
    ("equivocation", [CH], None, "two valid signed records at one position"),
    ("held_record_invalid", [CH], None, "a held record that does not verify"),
    ("held_other_scope", [CH], None, "a held record of another chain scope"),
] + [("checkpoint_" + name, [R], None, meaning) for name, meaning in (
    ("algorithm_unsupported", "a witness of a key type this verifier does not check"),
    ("before_transition", "the checkpoint is older than a key transition the policy names"),
    ("consistency_invalid", "the consistency proof does not hold"),
    ("consistency_unproven", "no consistency proof from the held checkpoint"),
    ("inclusion_invalid", "the inclusion proof does not hold"),
    ("key_fork", "two key changes from one log key: a log key has one successor"),
    ("leaf_malformed", "the leaf is not of its form"),
    ("note_malformed", "the checkpoint note is not of its form"),
    ("no_trusted_signature", "no signature of the log's key"),
    ("older_than_held", "the checkpoint is smaller than the held one"),
    ("origin_mismatch", "the checkpoint names another log"),
    ("proof_malformed", "the proof is not of its form"),
    ("quorum_not_met", "the witness quorum is not met"),
    ("signature_invalid", "a checkpoint signature does not verify"),
    ("split_view_at_held_size", "another root at the held size"),
    ("transition_root_mismatch", "the transition's root is not the checkpoint's"),
    ("transition_unendorsed", "a key transition no old key endorsed"),
    ("witness_reached_twice", "the witness policy reaches one witness from its quorum by more than one path"))] + [
    # lab-verify's own codes (the lab_ rule above); its answers that are not refusals are marked pass
    ("lab_v1_verified", [L, O], None, "pass: a record of version 1 whose signatures the kit's verifier of version 1 verified under the floor given, of a kind lab-verify reads, bound to the act hash given (exit 0, from lab-verify; verify_offline accepts it)"),
    ("lab_dev_key", [L, O, CH], None, "pass: a lab pass that is not a KMS pass (the record's signed signer, or an entry of the key file that holds a key that signed, is not kms), its signer accepted (degraded, never trust; exit 8, from lab-verify, verify_offline and verify_chain; a library's lab flag)"),
    ("lab_kms_key", [L, O], None, "pass: a lab pass under a lab KMS key: the record's signed signer is kms and every entry of the key file that holds its key says signer kms (degraded, never trust; exit 8)"),
    ("lab_recorded_no_authority", [L, O], None, "pass: a CEASE record, which authorises nothing (exit 0)"),
    ("lab_signature_unchecked_mldsa87", [L, O], None, "pass: not checked: an ML-DSA-87 signature lab-verify does not compute (exit 7)"),
    ("lab_act_hash_absent", [L], None, "the record carries no act_hash"),
    ("lab_authority_group_inconsistent", [R, L, CH, T], None,
     "a record of version 1 whose authority group is not the record format's: the statement or the allow decision "
     "without the whole group, or with one its consistency table refuses (the hands its approval_rule requires, its "
     "seats, basis and requester, one distinct approval record per seat); an evidence record (any other kind, a deny "
     "decision) that carries a member of it; hands_evidence; a verdict its kind does not sign (a decision signs allow "
     "or deny, a refusal signs refuse, no other kind signs one)"),
    ("lab_act_hash_alg_absent", [L], None, "the record carries no act_hash_alg"),
    ("lab_act_hash_alg_unknown", [L], "act_hash_alg_unknown", ""),
    ("lab_act_hash_mismatch", [L], "act_hash_mismatch", ""),
    ("lab_checkpoint_unchecked_mldsa87", [L], None, "log checkpoint flags given for an ML-DSA-87 record (no verify_receipt runs)"),
    ("lab_displayed_field_mismatch", [L], "displayed_field_mismatch", ""),
    ("lab_hands_unsupported", [L], None, "the record's hands label is not one lab-verify reads"),
    ("lab_helper_hash_mismatch", [L], "helper_hash_mismatch", ""),
    ("lab_key_algorithm_unknown", [L], "key_algorithm_unknown", ""),
    ("lab_key_file_malformed", [L], "key_file_malformed", ""),
    ("lab_key_fingerprint_mismatch", [L], "key_fingerprint_mismatch", ""),
    ("lab_key_id_mismatch", [L], "key_id_mismatch", ""),
    ("lab_pq_missing", [L], "pq_missing", ""),
    ("lab_cosignature_stripped", [L, O], "cosignature_stripped", ""),
    ("lab_receipt_hash_missing", [L], "receipt_hash_missing", ""),
    ("lab_key_not_dev", [L], None, "a signer-dev record under a key that is not a development key"),
    ("lab_key_not_prime_order", [L], "key_not_prime_order", ""),
    ("lab_key_not_valid_at_signing", [L], "key_not_valid_at_signing", ""),
    ("lab_key_public_key_malformed", [L], "key_public_key_malformed", ""),
    ("lab_key_revoked", [L], "key_revoked", ""),
    ("lab_key_status_not_active", [L], "key_status_unusable",
     "the key rule's key_status_unusable; chapter 4 (N-4.16) fixed this spelling"),
    ("lab_key_window_unreadable", [L], "key_window_unreadable", ""),
    ("lab_kms_key_arn_mismatch", [L], None, "the signed KMS key ARN is not the key file's"),
    ("lab_kms_key_not_kms", [L], None, "a signer-kms record under a key that is not a lab KMS key"),
    ("lab_label_missing", [L], None, "a lab label of the signed metadata is absent or another value"),
    ("lab_receipt_hash_mismatch", [L], "receipt_hash_mismatch", ""),
    ("lab_record_family_unsupported", [R, L, CH, T], "record_family_unsupported", ""),
    ("lab_record_kind_not_lab", [L], None, "the signed receipt_type is not a lab record kind"),
    ("lab_signature_malformed", [L], "signature_malformed", ""),
    ("lab_signature_non_canonical", [L], None,
     "an Ed25519 signature N-7.10 does not accept (non-canonical R, or S not below L); the others answer signature_invalid"),
    ("lab_signed_instant_unreadable", [L], "signed_instant_unreadable", ""),
    ("lab_signed_payload_unreadable", [L], "signed_payload_unreadable", ""),
    ("lab_signer_not_accepted", [L], "signer_not_accepted", ""),
    ("lab_verifier_unavailable", [L], "verifier_unavailable", ""),
    # rows named only through lab-verify (the lab_ rule): the unprefixed meaning
    ("helper_hash_mismatch", [], None, "a helper file of the release does not hash to its pinned SHA-256"),
    ("record_family_unsupported", [], None,
     "a record of a family this release does not read: not judged (a lab record whose profile is not lab, or a non-lab "
     "requisition.<kind>.v<n>; a record of version 1 whose kind is not one of the record kinds of version 1, whose "
     "schema is not requisition.receipt.v1 or whose profile is not production)"),
]


def code_table():
    rows = []
    for code, printed_by, same_as, meaning in CODES:
        row = {"code": code, "printed_by": sorted(printed_by), "same_as": same_as, "meaning": meaning}
        if meaning.startswith("pass: "):
            row["pass"], row["meaning"] = True, meaning[6:]
        rows.append(row)
    names = [r["code"] for r in rows]
    assert len(names) == len(set(names)), "a code twice in the table"
    for r in rows:
        assert r["code"].startswith("lab_") == (r["printed_by"][:1] == ["lab"] or "lab" in r["printed_by"]), r
        if r["same_as"] is not None:
            assert r["code"].startswith("lab_") and r["same_as"] in names, r
            assert r["same_as"] == r["code"][4:] or r["meaning"], "an exception to the lab_ rule says why: %r" % r
            if r["same_as"] == r["code"][4:]:
                r["meaning"] = "lab-verify's spelling of " + r["same_as"]
        elif r["code"].startswith("lab_"):
            assert r["code"][4:] not in names, "lab_X with a row X names it in same_as: %r" % r
    rows.sort(key=lambda r: r["code"])
    return rows



# MINTED ROWS. The files under cases/m-<world>/ were not made here: the issuing system wrote them (its real lab path
# under the record format of version 1, in two worlds: `commercial`, two signature lines, and `nss`, one), and the rows
# that read them are minted.json, made with them. This builder signs none of them and changes no byte: it lists each
# file as it is (so MANIFEST.sha256 pins it and --check compares it) and adds the rows to cases.json.
MINTED = os.path.join(ROOT, "minted.json")


def minted(corpus):
    with open(MINTED, "rb") as handle:
        rows = json.loads(handle.read())["cases"]
    worlds = sorted({row["files_of"] for row in rows})
    for world in worlds:
        top = os.path.join(CASES, world)
        for folder, dirs, files in os.walk(top):
            dirs.sort()
            for name in sorted(files):
                full = os.path.join(folder, name)
                with open(full, "rb") as handle:
                    corpus.files[os.path.relpath(full, ROOT)] = handle.read()
    taken = {row["id"] for row in corpus.rows}
    assert not taken & {row["id"] for row in rows}, "a minted row's id is taken"
    assert not any("needs" in row for row in rows), "a minted row carries a hand-written needs mark"
    corpus.rows.extend(rows)
    corpus.files["minted.json"] = open(MINTED, "rb").read()


# NEEDS. `needs` on a row is never written by hand: needs.json lists the ids tools/derive-needs.py derives (a receipt row
# whose answer, from the reference verifier run without its vendored ML-DSA-87 file, is usage,
# mldsa87_unavailable_in_runtime), and the marks are added to the rows here.
NEEDS = os.path.join(ROOT, "needs.json")


def needs(corpus):
    assert not any("needs" in row for row in corpus.rows), "a row carries a hand-written needs mark"
    with open(NEEDS, "rb") as handle:
        raw = handle.read()
    listed = set(json.loads(raw)["mldsa87"])
    ids = {row["id"] for row in corpus.rows if row["surface"] == "receipt"}
    assert listed <= ids, "needs.json names rows that are no receipt row: %s" % sorted(listed - ids)[:5]
    for row in corpus.rows:
        if row["id"] in listed:
            row["needs"] = ["mldsa87"]
    corpus.files["needs.json"] = raw


def main(argv):
    noble = None
    check = "--check" in argv
    if "--noble-dir" in argv:
        noble = argv[argv.index("--noble-dir") + 1]
    if noble is None:
        print("usage: build.py --noble-dir DIR [--check]", file=sys.stderr)
        return 2
    corpus = build(noble)
    minted(corpus)
    needs(corpus)
    table = (json.dumps({"format": "requisition-conformance/v1", "cases": corpus.rows}, indent=1, sort_keys=True,
                        ensure_ascii=True) + "\n").encode()
    outputs = dict(corpus.files)
    outputs["cases.json"] = table
    codes = code_table()
    known = {r["code"] for r in codes}
    unknown = sorted({r["expect"]["code"] for r in corpus.rows if r["expect"]["code"]} - known)
    assert not unknown, "codes in cases.json that the code table does not hold: %s" % unknown
    # every class of cases.json is a row of the README's table "The classes", and every row of it is a class some row
    # of cases.json has: no label goes undefined, and none is defined that no row tests
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        section = handle.read().split("\n## The classes\n", 1)[1].split("\n## ", 1)[0]
    defined = {line.split("`")[1] for line in section.splitlines() if line.startswith("| `")}
    used = {r["class"] for r in corpus.rows}
    assert used == defined, "classes without a README row: %s; README rows no case has: %s" % (
        sorted(used - defined), sorted(defined - used))
    outputs["codes.json"] = (json.dumps({"format": "requisition-conformance-codes/v1", "codes": codes}, indent=1,
                                        sort_keys=True, ensure_ascii=True) + "\n").encode()
    manifest = "".join("%s  %s\n" % (hashlib.sha256(data).hexdigest(), path) for path, data in sorted(outputs.items()))
    outputs["MANIFEST.sha256"] = manifest.encode()
    if check:
        bad = [p for p, d in outputs.items()
               if not os.path.isfile(os.path.join(ROOT, p)) or open(os.path.join(ROOT, p), "rb").read() != d]
        print("%d files, %d differ" % (len(outputs), len(bad)))
        for p in bad[:20]:
            print("differs: " + p)
        return 1 if bad else 0
    for path, data in outputs.items():
        full = os.path.join(ROOT, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(data)
    print("%d cases, %d files" % (len(corpus.rows), len(outputs)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
