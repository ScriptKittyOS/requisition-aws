# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The last guards of the command-line record checkers: no input ends in a traceback, and an empty act type is no act
type, even for a caller of verify_offline.act_hash that skips the command line's own check."""

import json
import pathlib
import subprocess
import sys

import pytest

from .test_verify_offline import vo

ROOT = pathlib.Path(__file__).resolve().parent.parent
CASE = ROOT / "tests" / "vectors" / "conformance" / "cases" / "c7-control-canonical"
ARGS = ROOT / "tests" / "vectors" / "conformance" / "cases" / "args.json"
LAB_VERIFY = ROOT / "tests" / "fixtures" / "requisition" / "bin" / "lab-verify"
INJECT = ("import json, runpy, sys\n"
          "def boom(*args, **kwargs):\n"
          "    raise RuntimeError('injected')\n"
          "json.loads = boom\n"
          "sys.argv = sys.argv[1:]\n"
          "runpy.run_path(sys.argv[0], run_name='__main__')\n")


@pytest.mark.parametrize("tool, args", [
    ("verify_offline.py", ["--arguments", str(ARGS), "--act-type", "payments.refund_send", "--record",
                           str(CASE / "record.json"), "--registry", str(CASE / "keys.json"), "--lab-verify",
                           str(LAB_VERIFY)]),
    ("verify_chain.py", ["--registry", str(CASE / "keys.json"), "--export", str(CASE / "export.json")]),
])
def test_an_exception_no_check_foresaw_is_usage_naming_its_type_never_a_traceback(tool, args):
    proc = subprocess.run([sys.executable, "-I", "-c", INJECT, str(ROOT / "bin" / tool), *args],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "RuntimeError" in proc.stderr and "Traceback" not in proc.stdout + proc.stderr


@pytest.mark.parametrize("act_type", ["", None, 7])
def test_act_hash_refuses_an_act_type_that_is_not_a_non_empty_text(act_type):
    with pytest.raises(vo.Refused) as refused:
        vo.act_hash(act_type, {"amount": 1})
    assert refused.value.code == "act_type_not_a_string"


def test_an_empty_act_type_is_usage_before_any_file_is_read(tmp_path):
    missing = str(tmp_path / "absent.json")
    proc = subprocess.run([sys.executable, "-I", str(ROOT / "bin" / "verify_offline.py"), "--arguments", missing,
                           "--act-type", "", "--record", missing, "--registry", missing, "--lab-verify", missing],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2 and "act_type_not_a_string" in proc.stderr and "NOT READ" not in proc.stdout


@pytest.mark.parametrize("member, shown", [("sequence", 1.0), ("sequence", True), ("status", ["x"])])
def test_the_gate_compares_displayed_members_by_type_and_value(member, shown):
    from requisition_aws import gate
    envelope = json.loads((CASE / "record.json").read_text())
    signed = json.loads(envelope["signed_payload"])
    assert gate._signed(dict(envelope, **{member: signed[member]}))["sequence"] == signed["sequence"]  # the control
    with pytest.raises(gate.RecordInvalid) as refused:
        gate._signed(dict(envelope, **{member: shown}))
    assert refused.value.code == "displayed_field_mismatch"
