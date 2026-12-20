# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Every verdict code the README names is a row of the one code table (tests/vectors/conformance/codes.json), with the
checker that prints it: the README's list of each checker's codes is exactly the table's rows that name that checker,
the table row of `bin/verify_chain.py` and of `bin/verify_offline.py` names only codes that tool prints, and every other
name of a code's shape in the README is either a row of the table or one of the names below, which are not codes of
that table (a member, a setting, or a code of the gate or of Requisition's server)."""

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
TABLE = json.loads((ROOT / "tests" / "vectors" / "conformance" / "codes.json").read_text(encoding="utf-8"))["codes"]
CODES = {row["code"]: set(row["printed_by"]) for row in TABLE}
SHAPE = re.compile(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")

# names of a code's shape the README uses that are not rows of the code table, each with what it is
NOT_CODES = {
    # members of a signed record, an answer or the arguments object
    "act_hash", "act_type", "approval_records", "approval_request_id", "approval_rule", "display_schema", "exec_not_after",
    "receipt_hash", "receipt_type", "release_id", "request_id", "schema_version", "subject_id", "act_id", "statement_id",
    # the gate's release and admission codes and the Strands hook's answer (the gate's own, README "answers" section)
    "allow_already_released", "approval_already_used", "authority_equivocated", "release_mismatch", "release_unstated",
    "cancel_tool", "caller_identity_absent",
    # Requisition's server: its signed deny and the encoder's refusal; a catalog state of the interceptor
    "statement_spent", "float_refused", "catalog_marks_cleared", "catalog_recheck_pending", "display_value_redactable",
    "list_changed",
    # settings, names of the package and of its demos
    "legacy_session", "requisition_aws", "aws_demo", "propose_execute",
    # the Hex package name of the Elixir receipt verifier (README "Install": the names this project publishes under)
    "requisition_receipt_verifier",
    # the names of a checker in the code table, and KeyRegistry's constructors
    "aws_lib", "from_bytes", "from_file", "from_env",
}


def listed():
    out = {}
    for line in README.splitlines():
        m = re.match(r"- `([a-z_]+)` \(.*?\): (.*)\.$", line)
        if m and m.group(1) in ("offline", "chain", "aws_lib"):
            out[m.group(1)] = set(re.findall(r"`([a-z0-9_]+)`", m.group(2)))
    return out


def test_each_checkers_list_is_the_code_tables_rows_for_it():
    lists = listed()
    assert set(lists) == {"offline", "chain", "aws_lib"}, sorted(lists)
    for checker, names in lists.items():
        assert names == {code for code, by in CODES.items() if checker in by}, checker


def test_the_tools_table_rows_name_only_codes_their_tool_prints():
    for tool, checker in (("bin/verify_chain.py", "chain"), ("bin/verify_offline.py", "offline")):
        row = next(line for line in README.splitlines() if line.startswith("| `%s` |" % tool))
        named = [n for n in re.findall(r"`([a-z0-9_]+)`", row) if n in CODES]
        assert [n for n in named if checker not in CODES[n]] == [], tool


def test_every_name_of_a_codes_shape_is_a_row_of_the_table_or_a_declared_name():
    names = set(SHAPE.findall(README))
    assert sorted(names - set(CODES) - NOT_CODES) == []
    assert sorted(NOT_CODES & set(CODES)) == [], "a declared name that is a code of the table"
    assert sorted(NOT_CODES - names) == [], "a declared name the README no longer uses"


def test_the_readme_says_what_verify_chain_answers_for_a_rotated_key(tmp_path):
    """The verify_chain row says a rotated key's records verify inside its window and a key the rule refuses is a trust
    refusal under the rule's code: measured here, a retired key's record inside its window passes (a lab pass: the
    vector's key is not a lab KMS key) and one after it is refused key_not_valid_at_signing, never signature_invalid."""
    import subprocess
    import sys

    from . import key_rule_harness as H

    row = next(line for line in README.splitlines() if line.startswith("| `bin/verify_chain.py` |"))
    assert "A rotated key's records verify inside the key's signing window" in row
    assert "never `signature_invalid`" in row
    vectors = {v["name"]: v for v in H.load_vectors()}
    retired = [v for v in vectors.values() if v["entry"].get("status") == "retired" and v["accept_signers"] is None]
    inside = [v for v in retired if v["expect"] is None]
    after = [v for v in retired if v["expect"] == "key_not_valid_at_signing"]
    assert inside and after
    for vector, want in [(inside[0], (8, "ok", None)), (after[0], (1, "FAIL", "key_not_valid_at_signing"))]:
        registry, envelope = H.build(vector, "ed25519")
        (tmp_path / "keys.json").write_text(json.dumps(registry))
        (tmp_path / "export.json").write_text(json.dumps({"records": [envelope]}))
        done = subprocess.run([sys.executable, "-I", str(ROOT / "bin" / "verify_chain.py"), "--registry",
                               str(tmp_path / "keys.json"), "--export", str(tmp_path / "export.json"), "--json",
                               "--accept-signer", "any"], capture_output=True, text=True, timeout=300)
        report = json.loads(done.stdout)
        codes = [f["code"] for f in report["failures"]]
        assert (done.returncode, report["result"], codes[0] if codes else None) == want, (vector["name"], done.stdout)
