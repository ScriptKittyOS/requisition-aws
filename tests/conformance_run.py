#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Run the conformance corpus through the verifiers named on the command line, and give a verdict about them.

    python3 conformance_run.py --corpus DIR --out DIR [--class C1[,C4...]]
        [--receipt VERIFY_RECEIPT_PY] [--lab LAB_VERIFY [--lab-helper RELPATH]]
        [--offline VERIFY_OFFLINE_PY --offline-lab LAB_VERIFY] [--chain VERIFY_CHAIN_PY] [--record-aws AWS_ROOT]
        [--kit KIT_DIR] [--without mldsa87]

A --receipt that is not a .py file is run as a program itself (the Hex package's escript). --kit runs the `kit` rows:
the kit's script named by the row, in a copy of the kit's files with the row's change made (pass: exit 0).
--without mldsa87 says the --receipt verifier's runtime cannot check an ML-DSA-87 signature (an Erlang/OTP without it):
a row that names mldsa87 in `needs` must then answer usage, mldsa87_unavailable_in_runtime (nothing judged), and every
other row as cases.json says, and the held-state file of such a row is as the relying party started with it (the row's
`held_state_before`, or none): nothing was judged, so nothing was written. Without it, every row answers as cases.json says.

The corpus is the folder of cases.json, MANIFEST.sha256 and cases/ (its README states the format). Each surface given
runs EVERY row of that surface (only the rows of the classes named, with --class); a surface not given runs none.

Exit 0 only when (1) every file the manifest lists has its SHA-256 and the manifest lists cases.json, (2) every row of
every surface given ran, (3) at least one row ran, and (4) every row answered as cases.json says: the verdict class
(pass, refuse, usage, unchecked), the code on a refusal and on any row that names one, the exit of the one exit table of these verifiers, and the held-state file
afterwards where the row names one. Exit 1 when a row answered otherwise (each such row is printed), 2 on a usage
error of this runner, 4 when the corpus is not the one its manifest describes (no verdict about the verifiers).

Codes. A command-line verifier's code is its last `verdict_code:` line; a library's is its error's `.code`. Every code
is a row of the corpus's code table, codes.json (the corpus README states it and its `lab_` rule): on the lab and
offline surfaces lab-verify's own code `lab_X` answers the row's code when the table's `same_as` of `lab_X` names it.
A refusal row with a code compares it; a usage row compares its code too (null: the answer must carry none).

OUT receives, per row, `<surface>/<row id>/output.txt` (the command and every byte it wrote) and `results.tsv`.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys

PY = sys.executable

# the one exit table (verify_receipt, lab-verify, verify_offline, verify_chain)
LAB_PASS = {"lab_dev_key": 8, "lab_kms_key": 8, "lab_recorded_no_authority": 0, "lab_v1_verified": 0}
ACCUSE = {"signature_malformed", "signature_invalid", "signature_non_canonical", "receipt_hash_missing",
          "receipt_hash_mismatch", "displayed_field_mismatch", "receipt_malformed", "key_id_mismatch",
          # a record of version 1 (VERDICTS.md)
          "envelope_malformed", "line_algorithm_mismatch", "signed_bytes_over_bound", "lab_authority_group_inconsistent"}
LAB_TRUST = {"lab_helper_hash_mismatch", "lab_record_family_unsupported", "lab_key_revoked",
             "lab_key_status_not_active", "lab_key_window_unreadable", "lab_signed_instant_unreadable",
             "lab_key_not_valid_at_signing", "lab_signer_not_accepted", "lab_key_not_prime_order",
             "lab_key_fingerprint_mismatch", "lab_key_public_key_malformed", "lab_verifier_unavailable",
             "lab_checkpoint_unchecked_mldsa87", "lab_pq_missing", "lab_cosignature_stripped", "lab_key_file_malformed"}
OFFLINE_PQ = {"pq_missing", "cosignature_malformed", "cosignature_invalid", "cosignature_stripped"}
OFFLINE_RECORD = {"act_hash_mismatch", "signed_payload_unreadable", "receipt_type_unexpected", "statement_id_mismatch",
                  "receipt_hash_missing"}
# verify_offline's pass: under a development key a lab pass, exit 8 and lab_dev_key (as lab-verify's); else 0, no code
OFFLINE_PASS = {"lab_dev_key": 8, None: 0}
CHECKPOINT_FLAGS = (("checkpoint", "--checkpoint"), ("inclusion_proof", "--inclusion-proof"),
                    ("witness_policy", "--witness-policy"), ("held_state", "--held-state"),
                    ("consistency_proof", "--consistency-proof"), ("key_transition", "--key-transition"),
                    ("held_to_transition_proof", "--held-to-transition-proof"))


def receipt_exit(code):
    """verify_receipt.py's exit for a refusal code (VERDICTS.md): 1 accuses the record, 6 the compromised key, 5 the
    rest (trust not established)."""
    if code in ACCUSE:
        return 1
    if code == "key_compromised":
        return 6
    return 5


def lab_exit(code):
    if code in LAB_TRUST:
        return 5
    if code is not None and code.startswith("lab_"):
        return 1
    return receipt_exit(code)


def offline_exit(code):
    if code in OFFLINE_PQ:
        return 4
    if code is not None and code.startswith("checkpoint_"):
        return 6
    if code in OFFLINE_RECORD:
        return 1
    return 3


def same_code(table, surface, answer, expected, actual):
    """Whether the code printed answers the row's: equal, or lab-verify's own lab_ code whose table row names it. A
    refusal row without a code takes any; a usage row without a code takes none."""
    if actual == expected:
        return True
    if expected is None:
        return answer != "usage"
    return (surface in ("lab", "offline") and isinstance(actual, str) and actual.startswith("lab_")
            and table.get(actual, {}).get("same_as") == expected)


def code_of(text):
    code = None
    for line in text.splitlines():
        if line.startswith("verdict_code:"):
            code = line.split(":", 1)[1].strip()
    return code


def judge_cli(surface, rc, text):
    """(answer, code, exit_ok) of a command-line answer, by the one exit table."""
    if rc is None or "Traceback (most recent call last)" in text or "internal error (" in text:
        return "crash", None, False
    code = code_of(text)
    if rc == 2:
        return "usage", code, True
    if surface == "receipt":
        if rc == 0:
            return "pass", None, True
        if rc in (1, 5, 6):
            code = "key_compromised" if rc == 6 and code is None else code
            return "refuse", code, receipt_exit(code) == rc
    elif surface == "lab":
        if code in LAB_PASS:
            return "pass", code, LAB_PASS[code] == rc
        if rc == 7:
            return "unchecked", code, True
        if rc in (1, 5, 6):
            code = "key_compromised" if rc == 6 and code is None else code
            return "refuse", code, lab_exit(code) == rc
    elif surface == "offline":
        if rc in (0, 8) and (code in OFFLINE_PASS or rc == 0):
            return "pass", code, OFFLINE_PASS.get(code) == rc
        if rc in (1, 3, 4, 6):
            return "refuse", code, offline_exit(code) == rc
    elif surface == "chain":
        if rc == 0:
            return "pass", None, True
        if rc == 8:
            # a lab pass (ONE DEFAULT ACCEPT SET): a key that verified is not a lab KMS key
            return "pass", code, code == "lab_dev_key"
        if rc == 1:
            return "refuse", code, True
    elif surface == "kit":
        if rc == 0:
            return "pass", None, True
        if rc in (1, 4):
            return "refuse", None, True
    return "crash", "exit %s" % rc, False


class Corpus:
    def __init__(self, root):
        self.root = os.path.abspath(root)

    def check_manifest(self):
        """The list of differences between the files and MANIFEST.sha256 (empty: the corpus is the one described)."""
        bad, listed = [], set()
        with open(os.path.join(self.root, "MANIFEST.sha256"), encoding="utf-8") as handle:
            for line in handle:
                digest, path = line.rstrip("\n").split("  ", 1)
                listed.add(path)
                full = os.path.join(self.root, path)
                if not os.path.isfile(full):
                    bad.append("missing: " + path)
                    continue
                with open(full, "rb") as f:
                    if hashlib.sha256(f.read()).hexdigest() != digest:
                        bad.append("differs: " + path)
        for name in ("cases.json", "codes.json", "minted.json", "needs.json"):
            if name not in listed:
                bad.append("the manifest does not list " + name)
        for top, _dirs, files in os.walk(os.path.join(self.root, "cases")):
            for name in files:
                rel = os.path.relpath(os.path.join(top, name), self.root)
                if rel not in listed:
                    bad.append("not in the manifest: " + rel)
        return bad

    def codes(self):
        with open(os.path.join(self.root, "codes.json"), encoding="utf-8") as handle:
            return {row["code"]: row for row in json.load(handle)["codes"]}

    def rows(self):
        with open(os.path.join(self.root, "cases.json"), encoding="utf-8") as handle:
            return json.load(handle)["cases"]

    def path(self, row, name):
        if name == "@args":
            return os.path.join(self.root, "cases", "args.json")
        if name == "@args-other":
            return os.path.join(self.root, "cases", "args-other.json")
        return os.path.join(self.root, "cases", row.get("files_of", row["id"]), name)


def checkpoint_args(corpus, row, scratch):
    """The checkpoint flags of a row. `@scratch:NAME` is a file in the row's own empty folder; where the row names
    `held_state_before`, that corpus file is copied there first (the held state the relying party starts with)."""
    out = []
    for key, flag in CHECKPOINT_FLAGS:
        value = row["inputs"].get(key)
        if value is None:
            continue
        if value.startswith("@scratch:"):
            out += [flag, os.path.join(scratch, value.split(":", 1)[1])]
            if key == "held_state" and "held_state_before" in row["inputs"]:
                with open(corpus.path(row, row["inputs"]["held_state_before"]), "rb") as source:
                    content = source.read()
                with open(out[-1], "wb") as target:
                    target.write(content)
        else:
            out += [flag, corpus.path(row, value)]
    return out


def cli_argv(opts, corpus, row, scratch):
    surface, i, flags = row["surface"], row["inputs"], list(row["flags"])
    if surface == "receipt":
        program = [PY, "-I", opts["receipt"]] if opts["receipt"].endswith(".py") else [opts["receipt"]]
        return program + ["--receipt", corpus.path(row, i["receipt"]),
                "--registry", corpus.path(row, i["registry"])] + checkpoint_args(corpus, row, scratch) + flags
    if surface == "lab":
        lab = opts["lab"]
        if "plant" in i:
            # a planted verify_receipt.py where lab-verify looks for its helper, beside a copy of lab-verify
            copy = os.path.join(scratch, "planted", "bin", os.path.basename(lab))
            os.makedirs(os.path.dirname(copy))
            shutil.copyfile(lab, copy)
            helper = os.path.normpath(os.path.join(os.path.dirname(copy), opts["lab-helper"]))
            os.makedirs(os.path.dirname(helper), exist_ok=True)
            shutil.copyfile(corpus.path(row, i["plant"]), helper)
            lab = copy
        return [PY, "-I", lab, "--receipt", corpus.path(row, i["receipt"]), "--registry",
                corpus.path(row, i["registry"]), "--act-hash", i["act_hash"]] + checkpoint_args(corpus, row, scratch) + flags
    if surface == "offline":
        return [PY, "-I", opts["offline"], "--arguments", corpus.path(row, i["arguments"]), "--act-type", i["act_type"],
                "--record", corpus.path(row, i["record"]), "--registry", corpus.path(row, i["registry"]),
                "--lab-verify", opts["offline-lab"]] + checkpoint_args(corpus, row, scratch) + flags
    if surface == "chain":
        v1 = ["--registry-v1", corpus.path(row, i["registry_v1"])] if "registry_v1" in i else []
        return [PY, "-I", opts["chain"], "--registry", corpus.path(row, i["registry"]),
                "--export", corpus.path(row, i["export"])] + v1 + flags
    if surface == "kit":
        return ["sh", os.path.join(kit_copy(opts["kit"], row, scratch), i["script"])] + flags
    raise ValueError(surface)


# the kit's files a `kit` row runs, and the change each row makes to its copy
KIT_FILES = ("verify.sh", "verifier", "record", "interop")


def kit_copy(kit, row, scratch):
    copy = os.path.join(scratch, "kit")
    os.makedirs(copy)
    for name in KIT_FILES:
        source = os.path.join(kit, name)
        (shutil.copytree if os.path.isdir(source) else shutil.copyfile)(source, os.path.join(copy, name))
    mutate = row["inputs"]["mutate"]
    if mutate == "copy-statement-over-decision":
        shutil.copyfile(os.path.join(copy, "record", "statement.json"), os.path.join(copy, "record", "decision.json"))
    elif mutate == "one-line-cases":
        cases = os.path.join(copy, "interop", "cases.tsv")
        with open(cases, encoding="utf-8") as handle:
            first = handle.readline()
        with open(cases, "w", encoding="utf-8") as handle:
            handle.write(first)
    else:
        raise ValueError("a kit row's change this runner does not make: %r" % mutate)
    return copy


def run_cli(argv):
    try:
        done = subprocess.run(argv, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"
    return done.returncode, (done.stdout + b"\n--- stderr ---\n" + done.stderr).decode("utf-8", "replace")


def record_judge(aws_root, corpus, row):
    """The requisition-aws gate's record path over one `record` row: (answer, code, detail). The record file's BYTES
    go to the library's own reader (gate.read_record_file: the reading rule, the record and its one co-signature by ONE
    RECORD, ONE ANSWER); this runner reads no member of the record file, so a library without a rule of the corpus
    fails its rows, and a library without the reader answers every record row usage. The key file is read as the gate
    reads its pinned key file (KeyRegistry.from_bytes); the record checks are the gate's own (gate._signed, the binding
    of _check_decision, KeyRegistry.check, Gate._cosigned)."""
    if aws_root not in sys.path:
        sys.path.insert(0, aws_root)
    from requisition_aws import canonical, gate
    from requisition_aws.client import loads_strict
    from requisition_aws.keys import KeyError_, KeyRegistry

    i, opts = row["inputs"], row.get("options") or {}
    try:
        with open(corpus.path(row, i["record"]), "rb") as handle:
            record_bytes = handle.read()
        with open(os.path.join(corpus.root, "cases", "args.json"), "rb") as handle:
            args = loads_strict(handle.read())
        with open(corpus.path(row, i["keys"]), "rb") as handle:
            key_bytes = handle.read()
    except (OSError, ValueError) as error:
        return "usage", None, "input not read: %s" % error
    reader = getattr(gate, "read_record_file", None)
    if reader is None:
        return "usage", None, "the library has no record file reader (requisition_aws.gate.read_record_file)"
    try:
        envelope, cosignature = reader(record_bytes)
    except ValueError as error:  # the reading rule, or two co-signatures for one record
        return "usage", None, "input not read: %s" % error
    # the row's accepted signers: absent, the constructor's default (kms alone); "any", every signer; else the labels
    accept = opts.get("acceptSigners")
    try:
        keys = (KeyRegistry.from_bytes(key_bytes) if accept is None
                else KeyRegistry.from_bytes(key_bytes, accept_signers=None if accept == "any" else accept))
    except KeyError_ as error:
        return "usage", getattr(error, "code", None), "key file not read: %s" % error
    answer = {} if cosignature is None else {"cosignature": cosignature}
    act_type = row.get("expect_act_type", "payments.refund_send")
    try:
        want = canonical.act_hash(act_type, args)
    except canonical.CanonicalRefusal as refusal:
        return "usage", None, "act hash not derived: %s" % refusal
    try:
        signed = gate._signed(envelope)
        md = signed["metadata"]
        wrong = [k for k, v in (("act_hash", want), ("act_type", act_type), ("act_hash_alg", canonical.ACT_HASH_ALG),
                                ("display_projection_digest", canonical.display_digest(args))) if md.get(k) != v]
        if wrong:
            return "refuse", "act_hash_mismatch", "binding: %s" % wrong
        reason = keys.check(envelope)
        if reason is not None:
            return "refuse", reason, "KeyRegistry.check"
        checker = object.__new__(gate.Gate)
        checker.keys = keys
        checker.require_pq = bool(opts.get("requirePq"))
        checker.allow_classical_only = bool(opts.get("allowClassicalOnly"))
        pq_checked = checker._cosigned(answer, envelope, md)
        # a gate with no lab flag (before 0.3.0) gives no lab pass: a row that expects one is then RED
        lab = getattr(checker, "_lab", lambda *_: False)(answer, envelope, pq_checked)
    except gate.RecordInvalid as error:
        return "refuse", getattr(error, "code", None), str(error)
    # a lab pass (the gate's lab flag) is named lab_dev_key, the one code of a lab pass
    return "pass", "lab_dev_key" if lab else None, "every check held" + (" (lab)" if lab else "")


def main(argv):
    opts, given, index = {"lab-helper": "../bench/holytrinity-v2/verifier/verify_receipt.py"}, set(), 0
    names = ("--corpus", "--out", "--class", "--receipt", "--lab", "--lab-helper", "--offline", "--offline-lab",
             "--chain", "--record-aws", "--kit", "--without")
    while index < len(argv):
        if argv[index] in names and index + 1 < len(argv) and argv[index] not in given:
            given.add(argv[index])
            opts[argv[index][2:]] = argv[index + 1]
            index += 2
        else:
            print("usage: %s (unknown or repeated argument %r)" % (__doc__.split("\n\n")[1].strip(), argv[index]),
                  file=sys.stderr)
            return 2
    if "corpus" not in opts or "out" not in opts or ("offline" in opts) != ("offline-lab" in opts):
        print("usage: --corpus and --out are required; --offline and --offline-lab go together", file=sys.stderr)
        return 2
    surfaces = [s for s, flag in (("receipt", "receipt"), ("lab", "lab"), ("offline", "offline"), ("chain", "chain"),
                                  ("record", "record-aws"), ("kit", "kit")) if flag in opts]
    if opts.get("without", "mldsa87") != "mldsa87":
        print("usage: --without names mldsa87, the one primitive a runtime may lack", file=sys.stderr)
        return 2
    classes = set(opts["class"].split(",")) if "class" in opts else None
    corpus = Corpus(opts["corpus"])
    bad = corpus.check_manifest()
    if bad:
        for line in bad[:20]:
            print(line)
        print("the corpus is not the one its manifest describes: no verdict about any verifier")
        return 4
    out = os.path.abspath(opts["out"])
    if os.path.exists(out):
        print("usage: %s exists; give a new folder" % out, file=sys.stderr)
        return 2
    table = corpus.codes()
    wanted = [r for r in corpus.rows() if r["surface"] in surfaces and (classes is None or r["class"] in classes)]
    os.makedirs(out)
    results = []
    for row in wanted:
        scratch = os.path.join(out, row["surface"], row["id"])
        os.makedirs(scratch)
        if row["surface"] == "record":
            try:
                answer, code, detail = record_judge(os.path.abspath(opts["record-aws"]), corpus, row)
            except Exception as error:  # an exception the library did not turn into an answer is a crash
                answer, code, detail = "crash", None, "%s: %s" % (type(error).__name__, error)
            exit_ok, rc, text = True, "-", detail + "\n"
        else:
            argv_ = cli_argv(opts, corpus, row, scratch)
            rc, text = run_cli(argv_)
            answer, code, exit_ok = judge_cli(row["surface"], rc, text)
            text = "$ " + " ".join(argv_) + "\n" + text
        with open(os.path.join(scratch, "output.txt"), "w", encoding="utf-8", errors="backslashreplace") as handle:
            handle.write(text)
        held = "-"
        not_judged = "without" in opts and row["surface"] == "receipt" and "mldsa87" in row.get("needs", ())
        # a row that names `held_after` checks the held-state file; so does every row not judged under --without, whether
        # or not it names `held_after`: a verifier that answers usage must also leave the file as it started
        if "held_after" in row or (not_judged and "held_state" in row["inputs"]):
            path = os.path.join(scratch, row["inputs"]["held_state"].split(":", 1)[1])
            got = None
            if os.path.exists(path):
                with open(path, encoding="utf-8") as handle:
                    got = json.load(handle)
            expected_held = row.get("held_after")
            if not_judged:
                # nothing was judged, so nothing was written: the file is as the relying party started with it
                expected_held = None
                if "held_state_before" in row["inputs"]:
                    with open(corpus.path(row, row["inputs"]["held_state_before"]), encoding="utf-8") as handle:
                        expected_held = json.load(handle)
            held = "ok" if got == expected_held else "WRONG(%s)" % json.dumps(got, sort_keys=True)
        want = row["expect"]
        if "without" in opts and row["surface"] == "receipt" and "mldsa87" in row.get("needs", ()):
            want = {"answer": "usage", "code": "mldsa87_unavailable_in_runtime"}
        green = (answer == want["answer"] and exit_ok and held in ("-", "ok")
                 and (answer not in ("refuse", "usage") or same_code(table, row["surface"], answer, want["code"], code))
                 and (want["code"] is None or same_code(table, row["surface"], answer, want["code"], code))
                 # a pass and a lab pass are two answers where a verifier gives both: the code is the row's exactly
                 and (answer != "pass" or row["surface"] not in ("offline", "chain", "record") or code == want["code"]))
        results.append((row, answer, code, rc, exit_ok, held, green))
    with open(os.path.join(out, "results.tsv"), "w", encoding="utf-8") as handle:
        handle.write("case\tclass\tsurface\texpected\texpected_code\tactual\tactual_code\texit\texit_ok\theld_after\tstatus\n")
        for row, answer, code, rc, exit_ok, held, green in results:
            handle.write("\t".join(str(x) for x in (row["id"], row["class"], row["surface"], row["expect"]["answer"],
                                                     row["expect"]["code"], answer, code, rc, exit_ok, held,
                                                     "GREEN" if green else "RED")) + "\n")
    red = [r for r in results if not r[6]]
    per = {}
    for row, *_rest in results:
        per[row["surface"]] = per.get(row["surface"], 0) + 1
    for row, answer, code, rc, exit_ok, held, _ in red:
        print("RED %s (%s, %s): expected %s %s, got %s %s, exit %s%s%s" % (
            row["id"], row["class"], row["surface"], row["expect"]["answer"], row["expect"]["code"] or "", answer,
            code or "", rc, "" if exit_ok else " (not the exit table's)", "" if held in ("-", "ok") else " held " + held))
    print("rows run: %d (%s); GREEN %d, RED %d" % (len(results), ", ".join("%s %d" % kv for kv in sorted(per.items())),
                                                   len(results) - len(red), len(red)))
    if not results:
        print("no row ran: no verdict")
        return 1
    if red:
        return 1
    print("every row answered as cases.json says")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
