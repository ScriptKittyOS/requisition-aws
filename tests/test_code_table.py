# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The one code table (tests/vectors/conformance/codes.json, a byte copy of the conformance corpus's) is the codes this
package prints: bin/verify_offline.py (`offline`), bin/verify_chain.py (`chain`), and the library, the gate's
RecordInvalid.code, KeyError_.code and the key check's reason (`aws_lib`).

The census is derived from the sources, never typed: every quoted text of a code's shape (lower-case words joined by
`_`) in a checker's files is either a row of the table that names the checker in `printed_by`, or one of the names below
that are not codes (a JSON member, a reason of the reading rule inside a message, an online gate refusal of another
class). Every row that names the checker is in its source. So a new code, or a code renamed in one checker only, fails
here until the table (in the corpus, then every copy) says it."""

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = ROOT / "tests" / "vectors" / "conformance" / "codes.json"
SHAPE = re.compile(r"""["']([a-z][a-z0-9]*(?:_[a-z0-9]+)+|equivocation)["']""")

MEMBERS = {"act_hash", "act_hash_alg", "act_type", "chain_scope", "cosignature_key_id", "decided_at",
           "decision_receipt_hash", "display_digest", "display_projection_digest", "exec_not_after", "export_rows",
           "held_records", "key_id", "kms_key_arn", "not_after", "occurred_at", "payload_hash", "previous_hash",
           "proposal_key", "public_key", "public_key_fingerprint", "receipt_hash", "receipt_type", "release_id",
           "reported_at", "request_id", "approval_request_id", "result_digest", "schema_version", "signed_payload",
           "statement_id", "subject_id", "subject_type", "tool_digest", "tool_name", "valid_from", "valid_to",
           "verdict_code", "refused_code", "sign_until", "verify_until",
           # the signed members the chain check reads for the seats of a record of version 1
           "approval_context", "approval_records", "credential_id_sha256", "passkey_record_id", "public_key_sha256",
           "principal_id",
           # the members of an approval's approval_context the chain check binds to the record that seats it
           "act_id", "event_type", "issued_at", "expires_at", "seat_index", "seats_required",
           # the members of the authority group of a record of version 1 (the chain check's family and group rules)
           "approval_rule", "authority_basis", "approver_authenticators", "hands_evidence", "user_id"}
# reasons of the reading rule and the encoders, named inside a message (the code is signed_payload_unreadable or usage)
READING = {"duplicate_key", "float_refused", "integer_out_of_range", "invalid_string", "invalid_utf8", "lone_surrogate",
           "malformed_json", "negative_zero", "non_string_key", "too_deep", "act_type_not_a_string"}
OTHER = {
    # a signed cosign.status value, never a code
    "seat_absent",
    # a row flag of bin/verify_chain.py (two co-signatures with one record); the code it prints is cosignature_invalid
    "cosignature_conflict",
    # a row flag of bin/verify_chain.py (a co-signature rides with a record of version 1); the code is cosignature_invalid
    "cosignature_beside",
    # a member of the held-state file (the SHA-384 of the log keys that signed the held checkpoint), never a code
    "log_keys",
    # the algorithm name of a key of record version 1, never a code
    "ecdsa_p384",
    # the approval rules and an authenticator class of the authority group of a record of version 1, never codes
    "record_only", "self_authorized", "one_approver", "two_person", "fips_attested",
    # argparse and file names
    "require_pq", "store_true", "requisition_vendored_ed25519", "requisition_vendored_mldsa",
    # the online gate's refusals of a release or a statement: GateRefused codes, not a record check's
    "approval_expired_at_execution", "approval_revoked", "release_mismatch", "release_unstated",
    "sanction_request_unknown", "statement_key_unknown", "statement_spent", "statement_unknown", "tool_mismatch",
}
# signed cosign.status values that are also the name of a code (the refusal of a record of version 1 whose signed bytes
# are over the bound, which bin/verify_chain.py prints for a row of version 1): bin/verify_offline.py and the library
# name them only as the status, never print them as a code, so their rows must name neither of those two checkers
STATUS_NAMED_AS_ANOTHER_CHECKERS_CODE = {"signed_bytes_over_bound"}
STATUS_ONLY_IN = ("offline", "aws_lib")
NOT_CODES = MEMBERS | READING | OTHER
CHECKERS = {
    "offline": ["bin/verify_offline.py"],
    "chain": ["bin/verify_chain.py"],
    "aws_lib": ["requisition_aws/gate.py", "requisition_aws/keys.py"],
}


def table():
    return {row["code"]: row for row in json.loads(TABLE.read_text(encoding="utf-8"))["codes"]}


def named(files):
    found = set()
    for name in files:
        found |= set(SHAPE.findall((ROOT / name).read_text(encoding="utf-8")))
    return found


def test_the_census_reads_a_population():
    # a floor, so an empty population (a moved file, a broken pattern) cannot pass
    for checker, files in CHECKERS.items():
        assert len(named(files) - NOT_CODES) >= 15, checker


def test_every_code_a_checker_names_is_its_row_of_the_table_and_every_row_is_named():
    rows = table()
    problems = []
    for checker, files in CHECKERS.items():
        found = named(files) - NOT_CODES - (STATUS_NAMED_AS_ANOTHER_CHECKERS_CODE if checker in STATUS_ONLY_IN else set())
        mine = {code for code, row in rows.items() if checker in row["printed_by"]}
        problems += ["%s names %s, not a row of codes.json" % (checker, c) for c in sorted(found - set(rows))]
        problems += ["%s names %s, whose row does not list it in printed_by" % (checker, c)
                     for c in sorted((found & set(rows)) - mine)]
        problems += ["codes.json lists %s as %s's, and its source does not name it" % (c, checker)
                     for c in sorted(mine - found)]
    assert problems == []


def test_the_names_that_are_not_codes_are_not_rows_of_the_table():
    assert sorted((NOT_CODES - STATUS_NAMED_AS_ANOTHER_CHECKERS_CODE) & set(table())) == []


def test_a_status_that_is_another_checkers_code_is_printed_by_none_of_this_packages_checkers():
    rows = table()
    for name in STATUS_NAMED_AS_ANOTHER_CHECKERS_CODE:
        assert name in rows, "%s is no longer a row of codes.json: move it back to OTHER" % name
        assert not set(rows[name]["printed_by"]) & set(STATUS_ONLY_IN), (name, rows[name]["printed_by"])


def test_the_lab_rule_only_lab_verify_names_lab_codes_and_verify_offline_names_them_to_pass_them_on():
    """A code starting lab_ is lab-verify's own (codes.json, the corpus README's lab_ rule): this package's checkers name
    one only where verify_offline accepts or passes on lab-verify's answer, and each such code is a lab row; and
    lab_dev_key, the one code of a lab pass, which verify_chain prints for its own (ONE DEFAULT ACCEPT SET), and the two
    rules every reader of a record of version 1 holds alike, which verify_chain prints under lab-verify's name."""
    rows = table()
    offline_lab = {c for c in named(CHECKERS["offline"]) if c.startswith("lab_")}
    assert offline_lab and all("lab" in rows[c]["printed_by"] for c in offline_lab)
    assert {c for c in named(CHECKERS["chain"]) if c.startswith("lab_")} == {
        "lab_dev_key", "lab_record_family_unsupported", "lab_authority_group_inconsistent"}
    assert all("lab" in rows[c]["printed_by"] for c in named(CHECKERS["chain"]) if c.startswith("lab_"))
    assert {c for c in named(CHECKERS["aws_lib"]) if c.startswith("lab_")} == set()


def test_a_usage_error_names_the_code_of_the_form_it_did_not_take():
    import subprocess
    import sys
    import tempfile
    with tempfile.TemporaryDirectory(dir=ROOT / "tests") as scratch:
        keys = pathlib.Path(scratch) / "keys.json"
        keys.write_text(json.dumps({"entries": [{"key_id": "k", "algorithm": "ed448"}]}))
        export = pathlib.Path(scratch) / "export.json"
        export.write_text(json.dumps({"records": []}))
        done = subprocess.run([sys.executable, "-I", str(ROOT / "bin" / "verify_chain.py"), "--registry", str(keys),
                               "--export", str(export)], capture_output=True, text=True, timeout=60)
        assert done.returncode == 2 and done.stdout.splitlines()[-1] == "verdict_code: key_algorithm_unknown", done
        keys.write_text(json.dumps({"entries": []}) + " " * 1048577)
        done = subprocess.run([sys.executable, "-I", str(ROOT / "bin" / "verify_chain.py"), "--registry", str(keys),
                               "--export", str(export)], capture_output=True, text=True, timeout=60)
        assert done.returncode == 2 and "verdict_code" not in done.stdout + done.stderr, done
        assert "over 1048576 bytes" in done.stderr, done
