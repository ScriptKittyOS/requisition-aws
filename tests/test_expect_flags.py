# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""bin/verify_offline.py --expect-receipt-type TYPE and --expect-statement-id HEX: the record is the one the caller
means. The signed receipt_type and the signed metadata.statement_id are compared with them, with the binding: a
difference is receipt_type_unexpected or statement_id_mismatch (exit 1). A statement copied over the decision it
authorised no longer passes as the decision. The record is the conformance corpus's c10-offline-pass-writes decision."""

import json
import pathlib
import subprocess
import sys

import pytest
from .lab_pass import lab_pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "bin" / "verify_offline.py"
LAB_VERIFY = ROOT / "tests" / "fixtures" / "requisition" / "bin" / "lab-verify"
CORPUS = ROOT / "tests" / "vectors" / "conformance" / "cases"
CASE = CORPUS / "c10-offline-pass-writes"
SIGNED = json.loads(json.loads((CASE / "record.json").read_text())["signed_payload"])
DECISION, STATEMENT_ID = SIGNED["receipt_type"], SIGNED["metadata"]["statement_id"]


def run(*flags):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), "--arguments", str(CORPUS / "args.json"), "--act-type",
                           "payments.refund_send", "--record", str(CASE / "record.json"), "--registry",
                           str(CASE / "keys.json"), "--lab-verify", str(LAB_VERIFY), "--allow-classical-only",
                           "--accept-signer", "any", *flags],
                          capture_output=True, text=True, timeout=120)


def test_the_record_the_caller_expects_passes():
    proc = run("--expect-receipt-type", DECISION, "--expect-statement-id", STATEMENT_ID)
    assert lab_pass(proc), proc.stdout + proc.stderr
    assert "  receipt_type: equal (expected %s, signed %s)" % (DECISION, DECISION) in proc.stdout.splitlines()
    assert "  statement_id: equal (expected %s, signed %s)" % (STATEMENT_ID, STATEMENT_ID) in proc.stdout.splitlines()


@pytest.mark.parametrize("flags, code", [
    (("--expect-receipt-type", "requisition.lab.statement.v0"), "receipt_type_unexpected"),
    (("--expect-statement-id", "0" * 64), "statement_id_mismatch"),
    (("--expect-receipt-type", "requisition.lab.statement.v0", "--expect-statement-id", "0" * 64),
     "receipt_type_unexpected"),
])
def test_another_record_than_the_one_expected_is_refused_with_its_code(flags, code):
    proc = run(*flags)
    assert proc.returncode == 1 and proc.stdout.splitlines()[-1] == "verdict_code: " + code, proc.stdout
    assert "verdict: PASS" not in proc.stdout


@pytest.mark.parametrize("flag", ["--expect-receipt-type", "--expect-statement-id"])
def test_each_flag_given_twice_is_usage(flag):
    proc = run(flag, "a", flag, "b")
    assert proc.returncode == 2 and "verdict" not in proc.stdout
