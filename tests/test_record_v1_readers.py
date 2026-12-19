# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""RECORD VERSION 1 in this package's offline tools. tests/vectors/record_v1_reader_vectors.v1.json (a byte copy of the
issuing system's vector file, pinned below) holds records of version 1 the issuing system's lab path wrote (two worlds:
the provider signer on the commercial floor, the kms signer on nss), its account chain export across the boundary from
version 0 to version 1, and generated mutations of the records and of their key file, each with the answer of the
offline verifier kit's verifier of version 1 (verify_receipt.py --floor).

  * bin/verify_chain.py's judge_v1 gives the kit's answer on every case: the same first code, or a pass;
  * bin/verify_offline.py, through the committed bin/lab-verify, gives it on every case: a kit refusal is FAIL exit 3
    with the kit's code (usage exit 2), a pass is exit 0 for a record that binds the act, and act_hash_mismatch (exit 1)
    for the approval and the enrolment record, which bind none;
  * bin/verify_chain.py reads the real account chain, CSV and JSON, across the boundary: ok; a broken SHA-384 link, a
    record of version 0 after the first of version 1, a record of version 1 dated before the row it follows, a tampered
    row of version 1, each FAIL with its code; the usage answers of a missing key file or floor;
  * THE SEATS OF A RECORD OF VERSION 1: in the issuing system's forgeries of each world's chain (signed by the world's
    own keys, so every signature and link holds), a record of version 1 whose seat is an approval whose key was
    enrolled only under version 0 is seat_record_version_0, one that names a record the chain does not hold is
    seat_record_absent, and one whose two approvals rest on one key is seat_record_shared (one that names an approval
    of version 0 by its SHA-256 is refused by the authority group first); seat_fault's every branch over generated rows;
  * THE FAMILY and THE AUTHORITY GROUP of a record of version 1, as lab-verify holds them: every forged record of the
    vectors (signed by the issuing system's keys, and refused by the kit's verifier as well) is refused with its class's code by
    verify_offline.py through lab-verify and by verify_chain.py at its row, and the issuing system's forged chains whose
    statement is of an unknown kind or the profile lab, or whose authority records sign no hands, fail at those rows;
    verify_chain.py's kinds are lab-verify's, and its rule over the group's members gives the issuing system's answer on
    every group of the bank (authority_groups) and lab-verify's answer on every forged record;
  * its ECDSA P-384 arithmetic is the kit verifier's text."""
import concurrent.futures
import copy
import csv
import base64
import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors" / "record_v1_reader_vectors.v1.json"
CHAIN = ROOT / "bin" / "verify_chain.py"
OFFLINE = ROOT / "bin" / "verify_offline.py"
FIXTURES = ROOT / "tests" / "fixtures" / "requisition"
LAB_VERIFY = FIXTURES / "bin" / "lab-verify"
KIT_VERIFIER = FIXTURES / "bench" / "holytrinity-v2" / "verifier" / "verify_receipt.py"
DOC = json.loads(VECTORS.read_text(encoding="utf-8"))
BINDS = ("statement", "decision_allow", "decision_deny", "use", "outcome")
AT = "2027-01-01T00:00:00Z"


def _chain():
    spec = importlib.util.spec_from_file_location("verify_chain_v1_test", CHAIN)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


VC = _chain()


def walk(value, path):
    for step in path[:-1]:
        value = value[step]
    return value, path[-1]


def apply(value, ops):
    """The vector file's mutations (its member "mutations"), in order, on a deep copy."""
    value = copy.deepcopy(value)
    for op in ops:
        kind = op[0]
        if kind == "set":
            parent, last = walk(value, op[1])
            parent[last] = copy.deepcopy(op[2])
        elif kind == "del":
            parent, last = walk(value, op[1])
            del parent[last]
        elif kind == "insert":
            parent, last = walk(value, op[1])
            parent.insert(last, copy.deepcopy(op[2]))
        elif kind in ("flip", "trim"):
            parent, last = walk(value, op[1])
            raw = bytearray(base64.b64decode(parent[last]))
            if kind == "flip":
                raw[op[2]] ^= 1
            else:
                raw = raw[:-op[2]]
            parent[last] = base64.b64encode(bytes(raw)).decode("ascii")
        elif kind == "replace":
            parent, last = walk(value, op[1])
            assert op[2] in parent[last], op
            parent[last] = parent[last].replace(op[2], op[3], 1)
        elif kind == "rehash":
            value["receipt_hash"] = hashlib.sha384(value["signed_payload"].encode("utf-8")).hexdigest()
        elif kind == "fingerprint":
            entry = value["entries"][op[1]]
            entry["public_key_fingerprint"] = hashlib.sha384(base64.b64decode(entry["public_key"])).hexdigest()
        else:
            raise ValueError(op)
    return value


def code_of(text):
    codes = [l[len("verdict_code: "):].strip() for l in text.splitlines() if l.startswith("verdict_code: ")]
    return codes[-1] if codes else None


def test_the_vector_file_is_the_pinned_copy():
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == "34b66b927ad1d623ca1a2fa8c03ef0f384f8b4acf07b8a77336a1f415e9b6730"
    assert len(DOC["cases"]) == 509
    assert sum(len(w["forged_records"]) for w in DOC["worlds"].values()) == 72
    assert len(DOC["authority_groups"]) == 318
    assert sorted(DOC["mutations"]) == ["del", "fingerprint", "flip", "insert", "rehash", "replace", "set", "trim"]


def test_verify_chain_judges_every_case_as_the_kit():
    class Ml:
        module = None

    def ml():
        if Ml.module is None:
            Ml.module = VC.load_pinned(VC.MLDSA_PATH, VC.MLDSA_SHA256, "requisition_vendored_mldsa")
        return Ml.module

    wrong = []
    for case in DOC["cases"]:
        if case["floor"] not in VC.FLOORS:
            continue  # the usage answers: test_verify_chain_usage
        world = DOC["worlds"][case["world"]]
        record = apply(world["records"][case["record"]], case["record_ops"])
        if not VC._is_v1(record):
            # no member signatures: not a record of version 1, and the kit's verifier refuses --floor for it (usage)
            assert case["expect"]["exit"] == 2, case["id"]
            continue
        keys = apply(world["keys"], case["key_ops"])
        code, _ = VC.judge_v1(record, keys, case["floor"], case["at"], ml)
        want = case["expect"]["code"]
        if code != want:
            wrong.append("%s: %s (kit: %s)" % (case["id"], code, want))
    assert wrong == []


def _offline(case, tmp):
    world = DOC["worlds"][case["world"]]
    folder = tmp / case["id"].replace("/", "_")
    folder.mkdir()
    (folder / "r.json").write_text(json.dumps(apply(world["records"][case["record"]], case["record_ops"])))
    (folder / "k.json").write_text(json.dumps(apply(world["keys"], case["key_ops"])))
    (folder / "a.json").write_text(json.dumps(world["args"]))
    argv = [sys.executable, "-I", str(OFFLINE), "--arguments", str(folder / "a.json"), "--act-type", world["act_type"],
            "--record", str(folder / "r.json"), "--lab-verify", str(LAB_VERIFY), "--registry", str(folder / "k.json"),
            "--at", case["at"]] + ([] if case["floor"] is None else ["--floor", case["floor"]])
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    expect = case["expect"]
    if expect["answer"] == "pass":
        want = (0, None) if case["record"] in BINDS else (1, "act_hash_mismatch")
    else:
        want = (2 if expect["exit"] == 2 else 3, expect["code"])
    got = (done.returncode, code_of(done.stdout + done.stderr))
    return None if got == want else "%s: %s, want %s" % (case["id"], got, want)


def test_verify_offline_through_lab_verify_answers_every_case_as_the_kit(tmp_path):
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        wrong = [w for w in pool.map(lambda c: _offline(c, tmp_path), DOC["cases"]) if w is not None]
    assert wrong == []


def test_the_committed_lab_verify_runs_the_kit_verifier_it_pins():
    assert hashlib.sha256(KIT_VERIFIER.read_bytes()).hexdigest() == DOC["verifier_sha256"]


def _run_chain(tmp, world_name, export, *extra, registry=True, registry_v1=True, floor=True):
    world = DOC["worlds"][world_name]
    (tmp / "lab.json").write_text(json.dumps(world["lab_keys"]))
    (tmp / "v1.json").write_text(json.dumps(world["keys"]))
    path = tmp / ("export.csv" if isinstance(export, str) else "export.json")
    path.write_text(export if isinstance(export, str) else json.dumps(export))
    argv = [sys.executable, "-I", str(CHAIN), "--export", str(path), "--accept-signer", "any", "--at", AT]
    argv += ["--registry", str(tmp / "lab.json")] if registry else []
    argv += ["--registry-v1", str(tmp / "v1.json")] if registry_v1 else []
    argv += ["--floor", world["floor"]] if floor else []
    done = subprocess.run(argv + list(extra), capture_output=True, text=True, timeout=300)
    return done.returncode, code_of(done.stdout), done.stdout + done.stderr


@pytest.mark.parametrize("world", sorted(DOC["worlds"]))
def test_verify_chain_reads_the_real_chain_across_the_boundary(tmp_path, world):
    export = DOC["worlds"][world]["export"]
    assert any("signatures" in r for r in export["records"]) and any("signatures" not in r for r in export["records"])
    rc, code, out = _run_chain(tmp_path, world, export)
    # the rows of version 0 are under the lab's dev key: a LAB PASS, the chain ok
    assert (rc, code) == (8, "lab_dev_key"), out
    assert "RESULT ok" in out and "records of version 0" in out and "--accept-signer judges the records of version 0" in out


def _csv(records):
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["chain_scope", "sequence", "signature", "key_id", "signed_payload", "receipt_hash", "cosignature",
                     "cosignature_key_id", "signatures"])
    for r in records:
        signed = json.loads(r["signed_payload"])
        cos = r.get("cosignature") or {}
        writer.writerow([signed["chain_scope"], signed["sequence"], r.get("signature", ""), r.get("key_id", ""),
                         r["signed_payload"], r["receipt_hash"], cos.get("signature", ""), cos.get("key_id", ""),
                         json.dumps(r["signatures"]) if "signatures" in r else ""])
    return out.getvalue()


def test_verify_chain_reads_the_export_csv_with_its_signatures_column(tmp_path):
    records = DOC["worlds"]["commercial"]["export"]["records"]
    rc, code, out = _run_chain(tmp_path, "commercial", _csv(records))
    assert (rc, code) == (8, "lab_dev_key"), out
    broken = [dict(r) for r in records]
    last = next(i for i, r in enumerate(broken) if "signatures" in r)
    broken[last]["signatures"] = []
    rc, code, out = _run_chain(tmp_path, "commercial", _csv(broken))
    assert (rc, code) == (1, "required_line_missing"), out
    garbled = _csv(records).replace('[{""algorithm"": ""mldsa87""', '[{""algorithm"": ""mldsa87"" x', 1)
    assert garbled != _csv(records)
    rc, code, out = _run_chain(tmp_path, "commercial", garbled)
    assert (rc, code) == (1, "envelope_malformed"), out


def _resigned(record, **members):
    """The record with signed members changed and its receipt hash made again (its signatures then cover other bytes)."""
    signed = json.loads(record["signed_payload"])
    signed.update(members)
    out = dict(record, signed_payload=json.dumps(signed, separators=(",", ":"), sort_keys=True))
    digest = hashlib.sha384 if "signatures" in record else hashlib.sha256
    out["receipt_hash"] = digest(out["signed_payload"].encode("utf-8")).hexdigest()
    return out


def _first_v1(records):
    return next(i for i, r in enumerate(records) if "signatures" in r)


def test_a_tampered_row_of_version_1_fails_with_the_kits_code(tmp_path):
    records = copy.deepcopy(DOC["worlds"]["nss"]["export"]["records"])
    i = _first_v1(records) + 2
    records[i] = apply(records[i], [["flip", ["signatures", 0, "signature"], 10]])
    rc, code, out = _run_chain(tmp_path, "nss", {"records": records})
    assert (rc, code) == (1, "signature_invalid"), out


def test_the_link_of_a_row_of_version_1_is_the_sha384_of_the_row_before(tmp_path):
    records = DOC["worlds"]["commercial"]["export"]["records"]
    i = _first_v1(records)
    signed = json.loads(records[i]["signed_payload"])
    before = records[i - 1]["signed_payload"].encode("utf-8")
    assert signed["previous_hash"] == hashlib.sha384(before).hexdigest()
    # a row of version 1 that links by the SHA-256 of the row before it (the link of version 0) is broken
    sha256_link = _resigned(records[i], previous_hash=hashlib.sha256(before).hexdigest())
    rc, code, out = _run_chain(tmp_path, "commercial", {"records": records[:i] + [sha256_link] + records[i + 1:]})
    assert rc == 1 and "FAIL link_broken at sequence %d" % signed["sequence"] in out and "not the SHA-384" in out, out


def test_a_record_of_version_0_after_the_first_of_version_1_is_a_downgrade(tmp_path):
    records = DOC["worlds"]["commercial"]["export"]["records"]
    last = records[-1]
    head = json.loads(last["signed_payload"])
    v0 = _resigned(records[0], sequence=head["sequence"] + 1,
                   previous_hash=hashlib.sha256(last["signed_payload"].encode("utf-8")).hexdigest())
    rc, code, out = _run_chain(tmp_path, "commercial", {"records": records + [v0]})
    assert rc == 1 and "FAIL record_version_downgrade at sequence %d" % (head["sequence"] + 1) in out, out
    # the honest chain has none
    rc, code, out = _run_chain(tmp_path, "commercial", {"records": records})
    assert "record_version_downgrade" not in out, out


def test_a_record_of_version_1_dated_before_the_row_it_follows_is_refused(tmp_path):
    records = copy.deepcopy(DOC["worlds"]["commercial"]["export"]["records"])
    i = _first_v1(records)
    records[i] = _resigned(records[i], occurred_at="2000-01-01T00:00:00Z")
    rc, code, out = _run_chain(tmp_path, "commercial", {"records": records})
    seq = json.loads(records[i]["signed_payload"])["sequence"]
    assert rc == 1 and "FAIL occurred_at_backwards at sequence %d" % seq in out, out


def test_occurred_before_compares_instants_only():
    class Row:
        def __init__(self, occurred):
            self.signed = {"occurred_at": occurred}
    assert VC._occurred_before(Row("2026-01-01T00:00:00Z"), Row("2026-01-01T00:00:01Z"))
    assert not VC._occurred_before(Row("2026-01-01T00:00:01Z"), Row("2026-01-01T00:00:01Z"))
    assert not VC._occurred_before(Row("2026-02-30T00:00:00Z"), Row("2026-03-01T00:00:01Z"))


def test_verify_chain_usage(tmp_path):
    export = DOC["worlds"]["nss"]["export"]
    rc, code, out = _run_chain(tmp_path, "nss", export, floor=False)
    assert (rc, code) == (2, "floor_missing"), out
    rc, code, out = _run_chain(tmp_path, "nss", export, "--floor", "fips", floor=False)
    assert (rc, code) == (2, "floor_unknown"), out
    rc, code, out = _run_chain(tmp_path, "nss", export, registry_v1=False)
    assert rc == 2 and "--registry-v1" in out, out
    rc, code, out = _run_chain(tmp_path, "nss", export, registry=False)
    assert rc == 2 and "no --registry was given" in out, out
    only_v1 = {"records": [r for r in export["records"] if "signatures" in r]}
    rc, code, out = _run_chain(tmp_path, "nss", only_v1, registry=False)
    # a chain export that starts at the boundary does not start at genesis: judged, not usage
    assert rc == 1 and code == "export_not_from_genesis", out
    # a record of version 1 that signs the scope of version 0 is not an account chain of its version
    records = copy.deepcopy(export["records"])
    i = _first_v1(records)
    signed = json.loads(records[i]["signed_payload"])
    assert signed["chain_scope"].startswith("requisition:account:")
    records[i]["signed_payload"] = records[i]["signed_payload"].replace('"requisition:account:', '"requisition-lab:account:', 1)
    records[i]["receipt_hash"] = hashlib.sha384(records[i]["signed_payload"].encode("utf-8")).hexdigest()
    rc, code, out = _run_chain(tmp_path, "nss", {"records": records})
    assert rc == 2 and "not an account chain of a record of version 1" in out, out


def test_the_p384_arithmetic_is_the_kit_verifiers_text():
    kit = KIT_VERIFIER.read_text(encoding="utf-8")
    mine = CHAIN.read_text(encoding="utf-8")
    start = kit.index("def p384_public_key(raw):")
    end = kit.index("# --- ML-DSA-87 verification: the vendored file")
    assert kit[start:end].rstrip() in mine


# THE KEY RULE OF VERSION 1 over a group of entries that hold one public key: the first refusal in the rule's order,
# whichever entry gives it. The vectors fault one entry at a time; here two entries of one key carry a fault each.
KEY_FAULTS = {
    "revoked": {"status": "revoked", "status_changed_at": "2026-01-01T00:00:00Z"},
    "status_unusable": {"status": "paused"},
    "window_unreadable": {"valid_from": "the first of January"},
    "not_valid_at_signing": {"valid_from": "2030-01-01T00:00:00Z"},
    "verification_ended": {"verify_until": "2026-06-01T00:00:00Z"},
}


def _two_faults(keys, algorithm, first, second):
    keys = copy.deepcopy(keys)
    entry = next(e for e in keys["entries"] if e["algorithm"] == algorithm)
    twin = dict(entry, key_id=entry["key_id"] + "_twin")
    entry.update(KEY_FAULTS[first])
    twin.update(KEY_FAULTS[second])
    keys["entries"].append(twin)
    return keys


def _kit(record, keys, floor, tmp):
    (tmp / "r.json").write_text(json.dumps(record))
    (tmp / "k.json").write_text(json.dumps(keys))
    done = subprocess.run([sys.executable, "-I", str(KIT_VERIFIER), "--receipt", str(tmp / "r.json"), "--registry",
                           str(tmp / "k.json"), "--floor", floor, "--at", AT], capture_output=True, text=True,
                          timeout=120)
    return done.returncode, code_of(done.stdout + done.stderr)


def test_the_key_rule_takes_the_first_refusal_of_a_key_held_by_two_entries_as_the_kit(tmp_path):
    ml = lambda: VC.load_pinned(VC.MLDSA_PATH, VC.MLDSA_SHA256, "requisition_vendored_mldsa")
    world = DOC["worlds"]["commercial"]
    record = world["records"]["statement"]
    seen, wrong = set(), []
    for first in KEY_FAULTS:
        for second in KEY_FAULTS:
            if first == second:
                continue
            keys = _two_faults(world["keys"], "mldsa87", first, second)
            rc, kit = _kit(record, keys, world["floor"], tmp_path)
            code, _ = VC.judge_v1(record, keys, world["floor"], AT, ml)
            seen.add(kit)
            if (rc == 0) != (code is None) or code != kit:
                wrong.append("%s + %s: %s (kit: exit %d, %s)" % (first, second, code, rc, kit))
    assert wrong == []
    # the population can tell the first refusal from the last: every fault's code is some pair's answer but one
    assert {"key_revoked", "key_status_unusable", "key_window_unreadable"} <= seen, seen


def test_a_cosignature_beside_a_row_of_version_1_is_cosignature_invalid(tmp_path):
    records = copy.deepcopy(DOC["worlds"]["commercial"]["export"]["records"])
    v0 = next(r for r in records if "signatures" not in r)
    i = _first_v1(records)
    records[i]["cosignature"] = dict(v0)
    rc, code, out = _run_chain(tmp_path, "commercial", {"records": records})
    assert (rc, code) == (1, "cosignature_invalid"), out


class _Answer:
    """A stand-in bin/lab-verify that gives one fixed answer: an exit and a verdict_code."""

    def __init__(self, tmp, rc, code):
        self.path = tmp / ("lab-verify-%d-%s" % (rc, code))
        self.path.write_text("import sys\nprint('verdict_code: %s')\nsys.exit(%d)\n" % (code, rc))


@pytest.mark.parametrize("rc,code", [(0, "lab_kms_key"), (0, "lab_dev_key"), (0, "signature_invalid"),
                                     (5, "lab_v1_verified")])
def test_verify_offline_passes_a_record_of_version_1_only_on_exit_0_with_lab_v1_verified(tmp_path, rc, code):
    world = DOC["worlds"]["commercial"]
    (tmp_path / "r.json").write_text(json.dumps(world["records"]["statement"]))
    (tmp_path / "k.json").write_text(json.dumps(world["keys"]))
    (tmp_path / "a.json").write_text(json.dumps(world["args"]))
    base = [sys.executable, "-I", str(OFFLINE), "--arguments", str(tmp_path / "a.json"), "--act-type",
            world["act_type"], "--record", str(tmp_path / "r.json"), "--registry", str(tmp_path / "k.json"),
            "--floor", world["floor"], "--at", AT, "--lab-verify"]
    real = subprocess.run(base + [str(LAB_VERIFY)], capture_output=True, text=True, timeout=120)
    assert (real.returncode, code_of(real.stdout)) == (0, None), real.stdout + real.stderr
    done = subprocess.run(base + [str(_Answer(tmp_path, rc, code).path)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 3, done.stdout + done.stderr
    assert code_of(done.stdout) == (code if code not in ("lab_kms_key", "lab_dev_key", "lab_v1_verified")
                                    else "inner_answer_unexpected"), done.stdout


# --- THE SEATS OF A RECORD OF VERSION 1 ------------------------------------------------------------------------------


# each forged chain: the one code it fails with, and on how many rows (the statement and the allow decision name the
# seats and carry the group; the statement alone has its family changed). An approval of version 0 is named by its
# SHA-256, which is not the hash form of a group of version 1: the authority group refuses it before the seat rule.
FORGED = {"seat_approval_v0": ("lab_authority_group_inconsistent", 2),
          "seat_enrolment_v0": ("seat_record_version_0", 2),
          "seat_absent": ("seat_record_absent", 2),
          "seat_one_key": ("seat_record_shared", 2),
          "family_unknown_kind": ("lab_record_family_unsupported", 1),
          "family_profile_lab": ("lab_record_family_unsupported", 1),
          "group_hands_absent": ("lab_authority_group_inconsistent", 2)}


@pytest.mark.parametrize("world", sorted(DOC["worlds"]))
@pytest.mark.parametrize("name", sorted(FORGED))
def test_a_forged_chain_signed_by_the_issuers_keys_fails_at_its_forged_rows(tmp_path, world, name):
    export = DOC["worlds"][world]["forged_exports"][name]
    want, rows = FORGED[name]
    rc, code, out = _run_chain(tmp_path, world, export)
    assert (rc, code) == (1, want), out
    # the forgery is signed and linked by the world's own keys: its rule is the only refusal, on each row it changed
    fails = [line.split()[1] for line in out.splitlines() if line.startswith("FAIL ")]
    assert fails == [want] * rows, out


def _forged(world, name):
    return DOC["worlds"][world]["forged_records"][name]


FORGED_RECORDS = [(w, n) for w in sorted(DOC["worlds"]) for n in sorted(DOC["worlds"][w]["forged_records"])]


def test_the_forged_records_are_of_both_classes_and_the_kit_refuses_each_as_the_readers_do():
    classes = {n.split("__")[0] for _, n in FORGED_RECORDS}
    assert classes == {"group", "family"}
    for world, name in FORGED_RECORDS:
        forged = _forged(world, name)
        assert forged["expect"] == {"answer": "refuse", **forged["reader"]}, name
        assert forged["reader"]["code"] == {"group": "lab_authority_group_inconsistent",
                                            "family": "lab_record_family_unsupported"}[name.split("__")[0]]


def _offline_forged(world_name, name, tmp):
    world = DOC["worlds"][world_name]
    folder = tmp / ("%s_%s" % (world_name, name))
    folder.mkdir()
    (folder / "r.json").write_text(json.dumps(_forged(world_name, name)["record"]))
    (folder / "k.json").write_text(json.dumps(world["keys"]))
    (folder / "a.json").write_text(json.dumps(world["args"]))
    argv = [sys.executable, "-I", str(OFFLINE), "--arguments", str(folder / "a.json"), "--act-type", world["act_type"],
            "--record", str(folder / "r.json"), "--lab-verify", str(LAB_VERIFY), "--registry", str(folder / "k.json"),
            "--at", AT, "--floor", world["floor"]]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    got = (done.returncode, code_of(done.stdout + done.stderr))
    want = (3, _forged(world_name, name)["reader"]["code"])
    return None if got == want else "%s/%s: %s, want %s" % (world_name, name, got, want)


def test_verify_offline_through_lab_verify_refuses_every_forged_record_with_its_class_code(tmp_path):
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        wrong = [w for w in pool.map(lambda wn: _offline_forged(wn[0], wn[1], tmp_path), FORGED_RECORDS) if w is not None]
    assert wrong == []


@pytest.mark.parametrize("world", sorted(DOC["worlds"]))
def test_verify_chain_refuses_every_forged_record_at_its_row(tmp_path, world):
    # each forged record in the place of the row of its sequence in the world's real chain: the row itself fails with
    # its class's code (the row after it no longer links to it: link_broken, beside)
    records = DOC["worlds"][world]["export"]["records"]
    wrong = []
    for name in sorted(DOC["worlds"][world]["forged_records"]):
        record = _forged(world, name)["record"]
        seq = json.loads(record["signed_payload"])["sequence"]
        export = {"records": [record if "signatures" in r and json.loads(r["signed_payload"])["sequence"] == seq else r
                              for r in records]}
        (tmp_path / name).mkdir()
        rc, _, out = _run_chain(tmp_path / name, world, export, "--json")
        failures = json.loads(out[:out.rindex("}") + 1])["failures"]
        at_row = [f["code"] for f in failures if f["sequence"] == seq]
        if at_row != [_forged(world, name)["reader"]["code"]] or rc != 1:
            wrong.append("%s: %s %s" % (name, rc, at_row))
    assert wrong == []


def _lab_verify_module():
    import runpy
    return runpy.run_path(str(LAB_VERIFY), run_name="lab_verify")


def test_verify_chain_holds_the_family_and_the_authority_group_as_lab_verify_does():
    lab = _lab_verify_module()
    # the kinds: one closed list (lab-verify holds their SHA-256)
    assert sorted(hashlib.sha256(k.encode()).hexdigest() for k in VC.V1_KINDS) == sorted(lab["V1_KINDS_SHA256"])
    for name in ("V1_RULE_HANDS", "V1_BASIS_KINDS", "V1_PRINCIPAL_TYPES", "V1_AUTHENTICATOR_CLASSES", "V1_GROUP",
                 "V1_AUTHORITY_KINDS"):
        assert getattr(VC, name) == lab[name], name
    # the bank: the issuing system's answer on every group
    wrong = [g["name"] for g in DOC["authority_groups"] if (VC.v1_group_fault(g["group"]) is None) != g["consistent"]]
    assert wrong == []
    assert {g["consistent"] for g in DOC["authority_groups"]} == {True, False}
    # every forged record and every record the issuing system wrote: the same answer as lab-verify's
    signed = [json.loads(f["record"]["signed_payload"]) for w in DOC["worlds"].values()
              for f in w["forged_records"].values()]
    signed += [json.loads(r["signed_payload"]) for w in DOC["worlds"].values() for r in w["records"].values()]
    for s in signed:
        md = s["metadata"] if isinstance(s.get("metadata"), dict) else {}
        assert (VC.v1_authority_fault(s, md) is None) == (lab["v1_authority_fault"](s, md) is None), s.get("receipt_type")
        assert (VC.v1_family_fault(s, md) is None) == (
            s.get("schema_version") == lab["V1_SCHEMA"] and lab["v1_family_type"](s.get("receipt_type"))
            and md.get("profile") == lab["V1_PROFILE"])


def test_the_seats_of_a_row_that_does_not_verify_are_not_judged(tmp_path):
    # the statement of a forgery whose seat is absent, its signature line broken: its own refusal, and the seat rule
    # for the allow decision only (a row that does not verify is no record, and holds no seat)
    export = copy.deepcopy(DOC["worlds"]["nss"]["forged_exports"]["seat_absent"])
    statement = next(r for r in export["records"]
                     if json.loads(r["signed_payload"])["receipt_type"] == "requisition.statement.v1")
    line = statement["signatures"][0]
    raw = bytearray(base64.b64decode(line["signature"]))
    raw[0] ^= 1
    line["signature"] = base64.b64encode(bytes(raw)).decode()
    rc, code, out = _run_chain(tmp_path, "nss", export)
    fails = [line.split()[1] for line in out.splitlines() if line.startswith("FAIL ")]
    assert rc == 1 and fails.count("seat_record_absent") == 1 and len(fails) == 2, out


@pytest.mark.parametrize("world", sorted(DOC["worlds"]))
def test_the_real_chain_names_its_seats_twice_and_holds_an_enrolment_of_version_0(world):
    # the real chain (ok in test_verify_chain_reads_the_real_chain_across_the_boundary) puts the rule to work: two
    # records name the seats, and an approver's key enrolled under version 0 before the switch is in it, unnamed
    signed = [json.loads(r["signed_payload"]) for r in DOC["worlds"][world]["export"]["records"]]
    assert sum("approval_records" in s["metadata"] for s in signed if s["schema_version"] == "requisition.receipt.v1") == 2
    assert [s["receipt_type"] for s in signed].count("requisition.lab.passkey_enrolment.v0") == 1


def _seat(seq, kind, metadata, v1=True, valid=True, subject_id=None, hash_=None):
    signed = {"receipt_type": kind, "sequence": seq, "metadata": metadata}
    if subject_id is not None:
        signed["subject_id"] = subject_id
    return types.SimpleNamespace(v1=v1, valid=valid, sequence=seq, hash=hash_ or ("%02x" % seq) * 48, signed=signed)


APPROVAL_MD = {"credential": {"passkey_record_id": "p1", "public_key_sha256": "k" * 64},
               "approval_context": {"credential_id_sha256": "c" * 64}}


def _approval(seq, kind="requisition.approval.v1", **kw):
    """The named approval (hash 03..), its key enrolled: only the changed member decides the answer."""
    return _seat(seq, kind, copy.deepcopy(APPROVAL_MD), hash_=("%02x" % 3) * 48, **kw)


def _seat_world(**change):
    """An enrolment (2), an approval naming its key (3), and a statement naming the approval (4); `change` replaces a
    row by name ("enrolment", "approval", "statement") with another, or None to leave it out."""
    rows = {
        "enrolment": _seat(2, "requisition.passkey_enrolment.v1",
                           {"public_key_sha256": "k" * 64, "credential_id_sha256": "c" * 64}, subject_id="p1"),
        "approval": _approval(3),
    }
    rows.update({k: v for k, v in change.items() if k != "statement"})
    statement = change.get("statement") or _seat(4, "requisition.statement.v1",
                                                 {"approval_rule": "one_approver",
                                                  "approval_records": [("%02x" % 3) * 48]})
    rows["statement"] = statement
    placed = sorted((r for r in rows.values() if r is not None), key=lambda r: r.sequence)
    return statement, placed


def _fault(**change):
    statement, placed = _seat_world(**change)
    fault = VC.seat_fault(statement, placed)
    return None if fault is None else fault[0]


def test_seat_fault_every_branch():
    assert _fault() is None
    # no seats named: nothing to hold
    assert _fault(statement=_seat(4, "requisition.decision.v1", {})) is None
    # the named approval is of version 0, or absent, or after the record, or at its position, or not valid, or of
    # another kind (each with its key enrolled under version 1: the approval alone decides)
    assert _fault(approval=_approval(3, "requisition.lab.approval.v0", v1=False)) == "seat_record_version_0"
    assert _fault(approval=None) == "seat_record_absent"
    assert _fault(approval=_approval(5)) == "seat_record_absent"
    assert _fault(approval=_approval(4)) == "seat_record_absent"
    assert _fault(approval=_approval(3, valid=False)) == "seat_record_absent"
    assert _fault(approval=_approval(3, "requisition.use.v1")) == "seat_record_absent"
    # approval_records that is not a list of hashes: text (none at all, or some), a number, an object
    for value in ("", "x", 5, {}):
        assert _fault(statement=_seat(4, "requisition.statement.v1", {"approval_rule": "one_approver",
                                                                      "approval_records": value})) == \
            "seat_record_absent", value
    # the key's enrolment: of version 0 only, absent, after the approval, not valid, another key or credential, another
    # passkey, another kind
    v0 = _seat(2, "requisition.lab.passkey_enrolment.v0", {"public_key_sha256": "k" * 64,
                                                           "credential_id_sha256": "c" * 64}, v1=False, subject_id="p1")
    assert _fault(enrolment=v0) == "seat_record_version_0"
    assert _fault(enrolment=None) == "seat_record_absent"
    late = _seat(4, "requisition.passkey_enrolment.v1", {"public_key_sha256": "k" * 64, "credential_id_sha256": "c" * 64},
                 subject_id="p1")
    assert _fault(enrolment=late, statement=_seat(5, "requisition.statement.v1",
                                                  {"approval_rule": "one_approver",
                                                   "approval_records": [("%02x" % 3) * 48]})) == "seat_record_absent"
    assert _fault(enrolment=_seat(2, "requisition.passkey_enrolment.v1", {"public_key_sha256": "k" * 64,
                                                                          "credential_id_sha256": "c" * 64},
                                  subject_id="p1", valid=False)) == "seat_record_absent"
    for other in ({"public_key_sha256": "x" * 64, "credential_id_sha256": "c" * 64},
                  {"public_key_sha256": "k" * 64, "credential_id_sha256": "x" * 64}):
        assert _fault(enrolment=_seat(2, "requisition.passkey_enrolment.v1", other, subject_id="p1")) == \
            "seat_record_absent"
    assert _fault(enrolment=_seat(2, "requisition.passkey_enrolment.v1", {"public_key_sha256": "k" * 64,
                                                                          "credential_id_sha256": "c" * 64},
                                  subject_id="p2")) == "seat_record_absent"
    assert _fault(enrolment=_seat(2, "requisition.use.v1", {"public_key_sha256": "k" * 64,
                                                            "credential_id_sha256": "c" * 64},
                                  subject_id="p1")) == "seat_record_absent"
    # an approval that names no passkey record is held by no enrolment, not even one that names none
    assert _fault(approval=_seat(3, "requisition.approval.v1",
                                 {"credential": {"public_key_sha256": "k" * 64},
                                  "approval_context": {"credential_id_sha256": "c" * 64}}),
                  enrolment=_seat(2, "requisition.passkey_enrolment.v1",
                                  {"public_key_sha256": "k" * 64, "credential_id_sha256": "c" * 64})) == \
        "seat_record_absent"
    # every seat is held, not the first only
    two = _seat(4, "requisition.statement.v1", {"approval_rule": "two_person",
                                                "approval_records": [("%02x" % 3) * 48, "ef" * 48]})
    assert _fault(statement=two) == "seat_record_absent"
    # a key enrolled under both versions: the enrolment of version 1 counts
    both_v0 = _seat(1, "requisition.lab.passkey_enrolment.v0", {"public_key_sha256": "k" * 64,
                                                                "credential_id_sha256": "c" * 64}, v1=False,
                    subject_id="p1")
    statement, placed = _seat_world()
    assert VC.seat_fault(statement, sorted(placed + [both_v0], key=lambda r: r.sequence)) is None


def _two_seat_world(second_md=None, second_principal="u2", first_principal="u1"):
    """Two enrolments (1, 2), two approvals (3, 5) naming the two keys, and a two_person statement (6) naming both;
    second_md replaces the second approval's credential members."""
    def approval(seq, passkey, key, cred, principal):
        md = {"credential": {"passkey_record_id": passkey, "public_key_sha256": key},
              "approval_context": {"credential_id_sha256": cred, "principal_id": principal}}
        return _seat(seq, "requisition.approval.v1", md, hash_=("%02x" % seq) * 48)
    e1 = _seat(1, "requisition.passkey_enrolment.v1", {"public_key_sha256": "k" * 64, "credential_id_sha256": "c" * 64},
               subject_id="p1")
    e2 = _seat(2, "requisition.passkey_enrolment.v1", {"public_key_sha256": "l" * 64, "credential_id_sha256": "d" * 64},
               subject_id="p2")
    a1 = approval(3, "p1", "k" * 64, "c" * 64, first_principal)
    a2 = approval(5, *(second_md or ("p2", "l" * 64, "d" * 64)), second_principal)
    statement = _seat(6, "requisition.statement.v1", {"approval_rule": "two_person",
                                                      "approval_records": [a1.hash, a2.hash]})
    return statement, [e1, e2, a1, a2, statement]


def test_seat_fault_counts_the_seats_its_rule_requires_and_two_seats_are_two_keys_of_two_approvers():
    statement, placed = _two_seat_world()
    assert VC.seat_fault(statement, placed) is None
    a1, a2 = placed[2], placed[3]
    # as many seats as the signed approval_rule requires: none for record_only, one, two; an unknown or absent rule
    for rule, records in (("two_person", [a1.hash]), ("two_person", []), ("one_approver", [a1.hash, a2.hash]),
                          ("self_authorized", []), ("record_only", [a1.hash]), ("unknown", [a1.hash]),
                          (None, [a1.hash]), (2, [a1.hash, a2.hash])):
        md = {"approval_records": records} if rule is None else {"approval_rule": rule, "approval_records": records}
        row = _seat(6, "requisition.statement.v1", md)
        fault = VC.seat_fault(row, placed[:4] + [row])
        assert fault is not None and fault[0] == "seat_record_absent", (rule, records)
    assert VC.seat_fault(_seat(6, "requisition.statement.v1", {"approval_rule": "record_only", "approval_records": []}),
                         placed) is None
    assert VC.seat_fault(_seat(6, "requisition.statement.v1", {"approval_rule": "one_approver",
                                                               "approval_records": [a2.hash]}), placed) is None
    # one approval named for both seats; and one record named for both seats that the chain does not hold: the two
    # seats are one record before either is read
    row = _seat(6, "requisition.statement.v1", {"approval_rule": "two_person", "approval_records": [a1.hash, a1.hash]})
    assert VC.seat_fault(row, placed[:4] + [row])[0] == "seat_record_shared"
    row = _seat(6, "requisition.statement.v1", {"approval_rule": "two_person", "approval_records": ["ab" * 48] * 2})
    assert VC.seat_fault(row, placed[:4] + [row])[0] == "seat_record_shared"
    # two approvals that rest on one passkey record, one key digest or one credential digest, or one approver
    for second, principal in ((("p1", "k" * 64, "c" * 64), "u2"), (("p2", "k" * 64, "d" * 64), "u2"),
                              (("p2", "l" * 64, "c" * 64), "u2"), (("p2", "l" * 64, "d" * 64), "u1")):
        statement, placed = _two_seat_world(second, principal)
        if second[0] == "p1":
            placed[1] = _seat(2, "requisition.passkey_enrolment.v1", {"public_key_sha256": "k" * 64,
                                                                      "credential_id_sha256": "c" * 64}, subject_id="p1")
        elif second[1] == "k" * 64 or second[2] == "c" * 64:
            placed[1] = _seat(2, "requisition.passkey_enrolment.v1", {"public_key_sha256": second[1],
                                                                      "credential_id_sha256": second[2]},
                              subject_id="p2")
        fault = VC.seat_fault(statement, placed)
        assert fault is not None and fault[0] == "seat_record_shared", (second, principal, fault)
        assert fault[2] == [placed[2], placed[3]]
    # one passkey record enrolled under two keys: the two approvals through it rest on one passkey, though each key
    # and each credential digest differs
    statement, placed = _two_seat_world(("p1", "l" * 64, "d" * 64), "u2")
    placed[1] = _seat(2, "requisition.passkey_enrolment.v1", {"public_key_sha256": "l" * 64,
                                                              "credential_id_sha256": "d" * 64}, subject_id="p1")
    fault = VC.seat_fault(statement, placed)
    assert fault is not None and fault[0] == "seat_record_shared" and fault[2] == [placed[2], placed[3]], fault
    # an approval that names no approver is not one approver with another that names none
    statement, placed = _two_seat_world(None, None, None)
    assert VC.seat_fault(statement, placed) is None
