# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""ONE RECORD, ONE ANSWER in the library itself (gate.cosignature_of), for the gate's reading of a /v1 answer and for
the record file reader (gate.read_record_file) the conformance runner hands a record file's bytes to: a member
"cosignature" beside the four fields of the record's own envelope is the co-signature when it is a four-field envelope
itself; one there and a different one beside it (the answer's member) are two, and which is meant is not read; a value
that is not a four-field envelope of text members (None, False, "", [], {}, a partial envelope, ...) is no co-signature,
wherever it sits. bin/verify_offline.py and bin/verify_chain.py read records so (cosignature_of there)."""

import base64
import json

import pytest

from requisition_aws import canonical, gate as gate_mod
from requisition_aws.client import Client
from requisition_aws.gate import Gate, RecordInvalid, arguments_object
from requisition_aws.keys import KeyRegistry
from requisition_aws.store import Store

from .conftest import ACT_TYPE, refund_args
from .fake_requisition import FakeRequisition
from .test_canonical import SEED_SCHEMA

pytestmark = pytest.mark.skipif(
    not hasattr(__import__("cryptography.hazmat.primitives.asymmetric", fromlist=["mldsa"]), "mldsa"),
    reason="cryptography without ML-DSA")


@pytest.fixture
def lab(tmp_path, clock):
    """A fake that co-signs, a gate that does not require post-quantum, and a flow up to the execute answer."""
    def make(cosign, tamper=None):
        server = FakeRequisition(act_types={ACT_TYPE: canonical.ArgsSchema(SEED_SCHEMA)}, now=clock.now, cosign=cosign)
        server.base_url = server.start()
        made.append(server)
        client = Client(server.base_url, server.credential, server.principal, timeout=5)
        g = Gate(client, Store(str(tmp_path / ("store-%d.json" % len(made))), clock=clock), approval_base_url="http://x",
                 keys=KeyRegistry.from_bytes(client.keys(), accept_signers=None), clock=clock, allow_classical_only=True)
        args = arguments_object("refund-agent", "s-1r", ACT_TYPE, refund_args())
        s = g.file_or_find(ACT_TYPE, args, caller="test-caller")
        server.approve(s.request_id)
        s = g.read(s, args)
        server.response_tamper = tamper
        return g, s, (lambda: g.execute(s, args, "nonce-1r"))
    made = []
    yield make
    for server in made:
        server.stop()


def not_cosignatures(genuine):
    """GENERATED: values that are not a four-field envelope of text members."""
    out = [None, False, True, 0, 1, -1, "", "x", [], [genuine], {}, {"signature": "x"}]
    for name in genuine:
        out.append({k: v for k, v in genuine.items() if k != name})
        for value in (None, 1, True, [], {}):
            out.append(dict(genuine, **{name: value}))
    return out


def verdict(g, answer, envelope):
    try:
        return "pass pq=%s" % g._cosigned(answer, envelope, gate_mod._signed(envelope)["metadata"])
    except RecordInvalid as error:
        return "refuse %s" % error.code


def test_a_value_that_is_not_a_four_field_envelope_is_no_cosignature_generated_forms(lab):
    g, _, execute = lab("seat_absent")
    d = execute()
    envelope = {k: v for k, v in d.decision.items() if k != "cosignature"}
    some = {"signature": "AA==", "key_id": "k", "signed_payload": envelope["signed_payload"],
            "receipt_hash": envelope["receipt_hash"]}
    forms = not_cosignatures(some)
    assert len(forms) > 30
    none = verdict(g, {}, envelope)
    assert none == "pass pq=False"
    for form in forms:
        assert verdict(g, {"cosignature": form}, envelope) == none, form
        # the same value carried beside the record's own four fields is none too
        assert verdict(g, {}, dict(envelope, cosignature=form)) == none, form


def test_announced_every_such_value_is_a_stripped_cosignature(lab):
    g, _, execute = lab("signed")
    d = execute()
    cos = d.response["cosignature"]
    for form in not_cosignatures(cos):
        assert verdict(g, {"cosignature": form}, d.decision) == "refuse cosignature_stripped", form


def test_a_cosignature_inside_the_decision_is_the_records_cosignature_through_the_gate(lab):
    def inside(answer):
        answer["decision"] = dict(answer["decision"], cosignature=answer.pop("cosignature"))
        return answer
    g, _, execute = lab("signed", inside)
    d = execute()
    assert d.allowed and d.pq_checked
    assert d.cosignature == d.decision["cosignature"]


def test_two_different_cosignatures_are_not_read_the_gate_refuses(lab):
    def two(answer):
        forged = dict(answer["cosignature"], signature=base64.b64encode(b"\x01" * 4627).decode())
        answer["decision"] = dict(answer["decision"], cosignature=forged)
        return answer
    g, _, execute = lab("signed", two)
    with pytest.raises(RecordInvalid) as caught:
        execute()
    assert caught.value.code == "cosignature_invalid"
    assert "two co-signatures" in str(caught.value)


def test_the_same_cosignature_in_both_places_is_one_and_a_forged_one_inside_is_judged(lab):
    g, _, execute = lab("signed")
    d = execute()
    cos = d.response["cosignature"]
    assert verdict(g, {"cosignature": dict(cos)}, dict(d.decision, cosignature=cos)) == "pass pq=True"
    for beside in (None, False, {}, {"signature": "x"}):
        assert verdict(g, {"cosignature": beside}, dict(d.decision, cosignature=cos)) == "pass pq=True"
    forged = dict(cos, signature=base64.b64encode(b"\x01" * 4627).decode())
    assert verdict(g, {}, dict(d.decision, cosignature=forged)) == "refuse cosignature_invalid"
    for inside, beside in ((forged, cos), (cos, forged)):
        assert verdict(g, {"cosignature": beside}, dict(d.decision, cosignature=inside)) == "refuse cosignature_invalid"


def test_the_record_file_reader_a_bare_record_or_the_decision_form_by_the_same_rule(lab):
    g, _, execute = lab("signed")
    d = execute()
    r, cos = d.decision, d.response["cosignature"]
    forged = dict(cos, signature=base64.b64encode(b"\x01" * 4627).decode())
    read = lambda value: gate_mod.read_record_file(json.dumps(value).encode())
    assert read(dict(r, cosignature=cos)) == (dict(r, cosignature=cos), cos)
    assert read({"decision": r, "cosignature": cos}) == (r, cos)
    assert read({"decision": dict(r, cosignature=cos)}) == (dict(r, cosignature=cos), cos)
    assert read({"decision": dict(r, cosignature=cos), "cosignature": False}) == (dict(r, cosignature=cos), cos)
    assert read({"decision": r, "cosignature": []}) == (r, None)
    assert read(r) == (r, None)
    with pytest.raises(gate_mod.CosignatureAmbiguous):
        read({"decision": dict(r, cosignature=forged), "cosignature": cos})
    assert issubclass(gate_mod.CosignatureAmbiguous, ValueError)
    # the file is read by the reading rule: a repeated member is not read
    with pytest.raises(ValueError):
        gate_mod.read_record_file(b'{"decision": {}, "decision": {}}')


def test_the_outcome_records_cosignature_is_read_by_the_one_rule(tmp_path, clock):
    """report_outcome: a co-signature inside the outcome record is its co-signature; beside it, the same one is one; a
    value that is not an envelope is none; one inside and a different one beside are two: not recorded."""
    from .test_cosign import flow, gate_for, server_for
    server = server_for(clock, "signed")
    try:
        g = gate_for(server, tmp_path, clock)
        _, _, d = flow(server, g)
        real = g.client.report_outcome
        first = real(d.statement_id, d.decision["receipt_hash"], "succeeded", "0" * 64)
        record, cos = first["record"], first["cosignature"]
        assert isinstance(cos, dict) and isinstance(cos.get("signature"), str)
        forged = dict(cos, signature=base64.b64encode(b"\x01" * 4627).decode())

        def answered(answer):
            g.client.report_outcome = lambda *a, **kw: answer
            try:
                return g.report_outcome(d, True, "REFUND SENT")
            finally:
                g.client.report_outcome = real
        assert answered({"record": dict(record, cosignature=cos)}).startswith("recorded")
        assert g.outcome_records[-1]["cosignature"] == cos
        assert answered({"record": dict(record, cosignature=cos), "cosignature": dict(cos)}).startswith("recorded")
        assert g.outcome_records[-1]["cosignature"] == cos
        assert answered({"record": record, "cosignature": False}).startswith("recorded")
        assert g.outcome_records[-1]["cosignature"] is None
        before = len(g.outcome_records)
        assert answered({"record": dict(record, cosignature=forged), "cosignature": cos}) == \
            "not recorded: the answer carries two co-signatures for the outcome record"
        assert len(g.outcome_records) == before
    finally:
        server.stop()
