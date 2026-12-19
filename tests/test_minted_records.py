# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The conformance corpus's minted record files (tests/vectors/conformance/minted.json, class V1W: records of version 1
the issuing system itself wrote and signed, as bare records, wrapped records, answers, and files that hold two) through
this package's record file reader, gate.read_record_file, so one record file gets one answer from every reader: a file
that is a record and holds another under decision, statement, record or receipt, or that holds two there, is not read
(RecordFormAmbiguous, code record_form_ambiguous); a file of one record is read, and the record read is the one
bin/verify_offline.py judges (its rows of the same files pass bound to the row's arguments, tests/test_conformance.py).
"""
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

from requisition_aws import canonical, gate

CORPUS = Path(__file__).resolve().parent / "vectors" / "conformance"
ROWS = [row for row in json.loads((CORPUS / "minted.json").read_text())["cases"] if row["class"] == "V1W"]


def test_the_minted_record_files_are_there():
    assert len(ROWS) == 42 and {row["expect"]["answer"] for row in ROWS} == {"pass", "usage"}


@pytest.mark.parametrize("row", ROWS, ids=[row["id"] for row in ROWS])
def test_one_record_file_one_record(row):
    folder = CORPUS / "cases" / row["files_of"]
    data = (folder / row["inputs"]["record"]).read_bytes()
    if row["expect"]["answer"] == "usage" and row["expect"]["code"] is None:
        # a record of version 1 alone under `receipt` is a record of the file and not one a reader judges: the file
        # reader hands it back as it is, the judge of the record (verify_offline.py) answers usage with no code
        assert gate.read_record_file(data) == (json.loads(data), None)
        return
    if row["expect"]["answer"] == "usage":
        with pytest.raises(gate.RecordFormAmbiguous) as raised:
            gate.read_record_file(data)
        assert raised.value.code == row["expect"]["code"] == "record_form_ambiguous"
        return
    record, _ = gate.read_record_file(data)
    # the record read is a record of version 1 whose signed act is the row's arguments under its act type
    signed = json.loads(record["signed_payload"])
    args = json.loads((folder / row["inputs"]["arguments"]).read_text())
    assert set(record) == {"signed_payload", "receipt_hash", "signatures"}
    md = signed["metadata"]
    if "act_hash" in md:
        assert md["act_hash"] == canonical.act_hash(row["inputs"]["act_type"], args, md["act_hash_alg"])


def _offline():
    path = Path(__file__).resolve().parent.parent / "bin" / "verify_offline.py"
    spec = importlib.util.spec_from_file_location("verify_offline_minted_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("world", ["m-commercial", "m-nss"])
def test_a_record_of_version_1_alone_under_receipt_counts_and_is_not_read(world):
    # under receipt a reader reads an AgentReceipt form, never an envelope: an issued record of version 1 there is a
    # record of the file (so beside another it makes two), but it is not the record judged, by either reader
    record = json.loads((CORPUS / "cases" / world / "records" / "statement.json").read_text())
    data = json.dumps({"receipt": record}).encode()
    assert gate.read_record_file(data) == ({"receipt": record}, None)
    offline = _offline()
    assert offline.record_in_file({"receipt": record}) == ("receipt", record)
    assert offline.v1_record_of({"receipt": record}) is None
    with pytest.raises(gate.RecordFormAmbiguous):
        gate.read_record_file(json.dumps({"receipt": record, "decision": record}).encode())


# --- the same records through bin/verify_chain.py's rules of version 1 --------------------------------------------------
# A chain's rows of version 1 are each held to the rules every reader of one holds: the closed envelope (class V1D: a
# member beside signed_payload, receipt_hash and signatures is envelope_malformed, as judge_v1 answers), the family and
# the authority group, a verdict signed by its kind only (class V1F). The corpus's receipt rows of these classes are
# the records; each gives the row's answer here.


def _chain():
    path = Path(__file__).resolve().parent.parent / "bin" / "verify_chain.py"
    spec = importlib.util.spec_from_file_location("verify_chain_minted_test", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


VC = _chain()
RECEIPT_ROWS = [row for row in json.loads((CORPUS / "minted.json").read_text())["cases"]
                if row["class"] in ("V1D", "V1F") and row["surface"] == "receipt"]
_ML = []


def _ml():
    if not _ML:
        _ML.append(VC.load_pinned(VC.MLDSA_PATH, VC.MLDSA_SHA256, "requisition_vendored_mldsa"))
    return _ML[0]


def test_the_minted_receipt_rows_are_there():
    assert len(RECEIPT_ROWS) == 152


@pytest.mark.parametrize("row", RECEIPT_ROWS, ids=[row["id"] for row in RECEIPT_ROWS])
def test_a_row_of_version_1_of_a_chain_answers_as_every_reader(row):
    folder = CORPUS / "cases" / row["files_of"]
    record = json.loads((folder / row["inputs"]["receipt"]).read_text())
    keys = json.loads((folder / row["inputs"]["registry"]).read_text())
    flags = row["flags"]
    floor, at = flags[flags.index("--floor") + 1], flags[flags.index("--at") + 1]
    code, why = VC.judge_v1(record, keys, floor, at, _ml)
    if code is None:
        signed = json.loads(record["signed_payload"])
        if VC.v1_family_fault(signed, signed["metadata"]) is not None:
            code = "lab_record_family_unsupported"
        elif VC.v1_authority_fault(signed, signed["metadata"]) is not None:
            code = "lab_authority_group_inconsistent"
    assert code == row["expect"]["code"], (code, why)


# --- the binding of a seat, member by member, on the chain the issuing system exported --------------------------------
# The rows of the corpus's real account chain (cases/m-commercial/chains/export.json) as the chain check places them;
# each case changes ONE member the binding reads (in the record that seats the approvals, an approval, or an enrolment)
# and the statement's or the allow decision's seats are then not bound to it. The chain rows of class V1C hold the
# same rule end to end (each forgery signed again by the issuing system's own signer); here each member is held alone.

EXPORT = CORPUS / "cases" / "m-commercial" / "chains" / "export.json"


def _placed():
    rows = []
    for row in json.loads(EXPORT.read_text())["records"]:
        signed = json.loads(row["signed_payload"])
        rows.append(types.SimpleNamespace(v1="signatures" in row, valid=True, sequence=signed["sequence"],
                                          hash=row["receipt_hash"], signed=signed))
    return rows


def _kind(rows, kind, verdict=None):
    return [r for r in rows if r.signed["receipt_type"] == kind
            and (verdict is None or r.signed["metadata"].get("verdict") == verdict)]


def _faults(rows):
    """The chain check's seat answers for the first act's statement and allow decision."""
    statement = _kind(rows, "requisition.statement.v1")[0]
    decision = _kind(rows, "requisition.decision.v1", "allow")[0]
    return [(VC.group_fault(r, rows) or VC.seat_fault(r, rows) or VC.binding_fault(r, rows) or (None,))[0]
            for r in (statement, decision)]


def test_the_real_chain_binds_every_seat():
    assert _faults(_placed()) == [None, None]


def _approvals(rows):
    statement = _kind(rows, "requisition.statement.v1")[0]
    named = statement.signed["metadata"]["approval_records"]
    return [next(r for r in rows if r.hash == h) for h in named]


def _context(row):
    return row.signed["metadata"]["approval_context"]


def _both(rows, change):
    """`change` applied to the first act's statement and allow decision alike (their group stays one)."""
    for row in (_kind(rows, "requisition.statement.v1")[0], _kind(rows, "requisition.decision.v1", "allow")[0]):
        change(row.signed["metadata"])


def _the_next_second(instant):
    """The second after ``instant`` (``YYYY-MM-DDTHH:MM:SSZ``), whatever second the record was minted in."""
    import datetime

    when = datetime.datetime.strptime(instant, "%Y-%m-%dT%H:%M:%SZ") + datetime.timedelta(seconds=1)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


UNBOUND = {
    "act_hash": lambda rows: _both(rows, lambda md: md.update(act_hash="0" * 96)),
    "act_hash_alg": lambda rows: _both(rows, lambda md: md.update(act_hash_alg="sha384+canonical_payload.v2")),
    "approval_request_id": lambda rows: _both(rows, lambda md: md.update(
        approval_request_id="00000000-0000-4000-8000-000000000001")),
    "event_type of seat 1": lambda rows: _context(_approvals(rows)[0]).update(event_type="coapproved"),
    "event_type of seat 2": lambda rows: _context(_approvals(rows)[1]).update(event_type="approved"),
    "event_type rejected": lambda rows: _context(_approvals(rows)[1]).update(event_type="rejected"),
    "sanctioners swapped": lambda rows: _both(rows, lambda md: md.update(sanctioners=md["sanctioners"][::-1])),
    "requester is seat 1's principal": lambda rows: _both(rows, lambda md: md["requester"].update(
        user_id=md["sanctioners"][0])),
    "seat_index": lambda rows: _context(_approvals(rows)[0]).update(seat_index=2),
    "seat_index as text": lambda rows: _context(_approvals(rows)[0]).update(seat_index="1"),
    "seat_index as true": lambda rows: _context(_approvals(rows)[0]).update(seat_index=True),
    "seats_required as a float": lambda rows: _context(_approvals(rows)[1]).update(seats_required=2.0),
    "seats_required": lambda rows: _context(_approvals(rows)[1]).update(seats_required=1),
    "issued after iat's second": lambda rows: _context(_approvals(rows)[0]).update(
        issued_at=_the_next_second(_kind(rows, "requisition.statement.v1")[0].signed["metadata"]["iat"])),
    "expired at iat": lambda rows: _context(_approvals(rows)[0]).update(
        expires_at=_kind(rows, "requisition.statement.v1")[0].signed["metadata"]["iat"]),
    "issued_at not an instant": lambda rows: _context(_approvals(rows)[0]).update(issued_at="2026-12-11 22:35:30Z"),
    "statement iat absent": lambda rows: _kind(rows, "requisition.statement.v1")[0].signed["metadata"].pop("iat"),
    "enrolment principal": lambda rows: next(
        r for r in _kind(rows, "requisition.passkey_enrolment.v1")
        if r.signed["subject_id"] == _approvals(rows)[1].signed["metadata"]["credential"]["passkey_record_id"]
    ).signed["metadata"].update(principal_id="00000000-0000-4000-8000-00000000000a"),
}


@pytest.mark.parametrize("name", sorted(UNBOUND))
def test_one_member_changed_unbinds_the_seats(name):
    rows = _placed()
    UNBOUND[name](rows)
    assert _faults(rows) == ["seat_record_unbound", "seat_record_unbound"], name


def test_a_window_held_at_the_second_iat_is_signed_in():
    # iat is signed to the whole second: an approval issued later in that second, or expiring later in it, holds it
    rows = _placed()
    iat = _kind(rows, "requisition.statement.v1")[0].signed["metadata"]["iat"]
    _context(_approvals(rows)[0]).update(issued_at=iat[:-1] + ".999999Z", expires_at=iat[:-1] + ".000001Z")
    assert _faults(rows) == [None, None]


@pytest.mark.parametrize("name", ["approval_rule", "authority_basis", "requester", "sanctioners", "approval_records",
                                  "approver_authenticators", "hands", "statement_id"])
def test_an_allow_decision_carries_its_statements_group(name):
    rows = _placed()
    md = _kind(rows, "requisition.decision.v1", "allow")[0].signed["metadata"]
    md[name] = {"statement_id": "0" * 96, "hands": "one-person"}.get(name, {"changed": True})
    assert _faults(rows)[1] == "authority_group_mismatch", name
