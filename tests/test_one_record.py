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


def test_the_record_file_reader_reads_the_record_forms_bin_verify_offline_reads(lab):
    """One file, one answer: a record file is read here as bin/verify_offline.py reads it (envelope_of). A file that is a
    four-field envelope is the record, whatever members that hold no record ride beside its fields; otherwise the record is the four-field
    envelope under "decision" (POST /v1/execute), "statement" (GET /v1/sanction-requests/:id) or "record" (POST
    /v1/outcome, and the record files the demo writes), and a member under one of those names that is not an envelope
    holds no record. Two records in one file are not read (ValueError: usage), never one of them judged in silence."""
    g, _, execute = lab("signed")
    d = execute()
    r, cos = d.decision, d.response["cosignature"]
    read = lambda value: gate_mod.read_record_file(json.dumps(value).encode())
    for name in ("decision", "statement", "record"):
        assert read({name: r, "cosignature": cos}) == (r, cos), name
        assert read({name: dict(r, cosignature=cos)}) == (dict(r, cosignature=cos), cos), name
    # a member under a record's name that holds no envelope is no record, beside one that does
    assert read({"decision": None, "statement": r, "cosignature": cos}) == (r, cos)
    assert read({"record": "x", "decision": r, "cosignature": cos}) == (r, cos)
    # the file is itself an envelope: the record, its other members displayed members (judged against the signed bytes)
    for extra in ({"decision": None}, {"statement": None}, {"record": "x"}):
        assert read(dict(r, **extra)) == (dict(r, **extra), None), extra
    # a record that holds another record under one of the names is two records: not read (bin/verify_offline.py's
    # record_in_file reads it the same way)
    with pytest.raises(gate_mod.RecordFormAmbiguous):
        read(dict(r, decision=dict(r)))
    # two records in one file: not read, whichever two names, the same record twice included
    for a, b in (("decision", "statement"), ("decision", "record"), ("statement", "record")):
        with pytest.raises(ValueError):
            read({a: r, b: r, "cosignature": cos})
    # an ML-DSA-87 record's AgentReceipt form under "receipt" (which bin/verify_offline.py reads) beside a record is two
    form = {k: r["key_id"] for k in ("chain_scope", "sequence", "receipt_type", "subject_type", "subject_id", "status",
                                     "payload_hash", "previous_hash", "occurred_at", "metadata", "schema_version")}
    with pytest.raises(ValueError):
        read({"decision": r, "receipt": dict(form, signature="x", key_id="y")})
    assert read({"decision": r, "receipt": dict(form, signature=7, key_id="y")}) == (r, None)
    # a file of the envelope's shape whose receipt_hash is not text is the record (refused when checked), not searched;
    # holding another record, it is two: not read
    hashless = {k: v for k, v in r.items() if k != "receipt_hash"}
    assert read(hashless) == (hashless, None)
    with pytest.raises(gate_mod.RecordFormAmbiguous):
        read(dict(hashless, decision=r))
    # no envelope under any name: the record is not a four-field envelope (refused record_malformed when checked)
    assert read({"decision": "x", "cosignature": cos})[0] == "x"
    assert read({"statement": {"signature": "x"}})[0] == {"statement": {"signature": "x"}}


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


def test_the_record_file_reader_counts_a_record_under_every_name_as_bin_verify_offline_does(lab):
    """One file, one answer: each of decision, statement, record and receipt counts as a record when it holds a
    four-field envelope or an AgentReceipt form (bin/verify_offline.py's RECORD_FORMS), so a file holding two is not
    read here either (ValueError), whichever names hold them; an envelope under receipt counts but is not read (that
    check reads a form there); a file that is itself an AgentReceipt form is the record (this library does not read
    forms: refused when checked)."""
    g, _, execute = lab("signed")
    r = execute().decision
    read = lambda value: gate_mod.read_record_file(json.dumps(value).encode())
    form = dict({k: r["key_id"] for k in gate_mod.AGENT_RECEIPT_FIELDS}, signature="x", key_id="y")
    # an envelope under receipt beside an envelope under another name: two records
    for name in ("decision", "statement", "record"):
        with pytest.raises(ValueError):
            read({name: r, "receipt": dict(r)})
    # an AgentReceipt form under decision, statement or record beside an envelope under another name: two records
    for a in ("decision", "statement", "record"):
        for b in ("decision", "statement", "record", "receipt"):
            if a != b:
                with pytest.raises(ValueError):
                    read({a: form, b: r})
    # an envelope alone under receipt is no record this reader reads (refused record_malformed when checked)
    assert read({"receipt": r})[0] == {"receipt": r}
    assert read({"decision": "x", "receipt": r})[0] == "x"
    # a file that is itself an AgentReceipt form is the form; with an envelope beside its fields, it is two: not read
    assert read(form)[0] == form
    with pytest.raises(gate_mod.RecordFormAmbiguous):
        read(dict(form, decision=r))


def _generated_record_files():
    """Every combination of the four names x eight values, a co-signature beside or not, and eleven top-level shapes
    (12,299 files)."""
    import itertools
    fields = gate_mod.AGENT_RECEIPT_FIELDS

    def env(tag):
        return {"signature": "sig" + tag, "key_id": "k" + tag, "signed_payload": "p" + tag, "receipt_hash": "h" + tag}

    def hashless(tag):
        return {"signature": "sig" + tag, "key_id": "k" + tag, "signed_payload": "p" + tag}

    def form(tag):
        d = {k: (1 if k == "sequence" else ({} if k == "metadata" else k + tag)) for k in fields}
        d.update(signature="sig" + tag, key_id="k" + tag)
        return d

    values = {"-": None, "E": env, "H": hashless, "F": form, "null": lambda t: None, "txt": lambda t: "x",
              "part": lambda t: {"signature": "x"}, "{}": lambda t: {}}
    names = ("decision", "statement", "record", "receipt")
    for combo in itertools.product(values, repeat=4):
        for cos in ("-", "C", "Cnull"):
            f = {name: values[v](name[:3]) for name, v in zip(names, combo) if v != "-"}
            if cos == "C":
                f["cosignature"] = env("cos")
            elif cos == "Cnull":
                f["cosignature"] = None
            yield f
    yield from (env("top"), hashless("top"), form("top"), [env("x")], "x", dict(env("top"), decision=env("dec")),
                dict(form("top"), decision=env("dec")), dict(env("top"), cosignature=env("cos")),
                dict(hashless("top"), record=env("rec")),
                {"decision": dict(env("dec"), cosignature=env("c1")), "cosignature": env("c2")},
                {"decision": dict(env("dec"), cosignature=env("c1")), "cosignature": env("c1")})


def test_the_record_file_reader_and_bin_verify_offline_judge_the_same_record_in_every_generated_file():
    """One file, one answer, over 12,299 generated files: where bin/verify_offline.py judges a four-field envelope, this
    reader gives the same envelope and co-signature; where that check refuses, this reader gives no envelope (refused
    when checked, or ValueError). The one stated difference: an AgentReceipt form, which that check converts and this
    library does not read, is given as the form itself."""
    import importlib.util
    import pathlib
    path = pathlib.Path(__file__).resolve().parent.parent / "bin" / "verify_offline.py"
    spec = importlib.util.spec_from_file_location("verify_offline_one_record", path)
    v = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(v)
    differ, count = [], 0
    for f in _generated_record_files():
        count += 1
        data = json.dumps(f).encode()
        try:
            rec, cos = gate_mod.read_record_file(data)
            mine = ("judge", rec, cos) if v._is_envelope(rec) else ("form", rec) if v._is_form(rec) else ("refuse",)
        except ValueError:
            mine = ("refuse",)
        try:
            e = v.envelope_of(v.loads_strict(data))
            c = v.cosignature_of(v.loads_strict(data))
            theirs = ("judge", e, None if c is v.NO_COSIGNATURE else c) if v._is_envelope(e) else ("refuse",)
        except (v.Refused, ValueError):
            theirs = ("refuse",)
        if mine[0] == "form":
            same = theirs == ("refuse",) or theirs[1] == v.envelope_from_form(mine[1])
        else:
            same = mine == theirs
        if not same:
            differ.append(f)
    assert count == 12299
    assert differ == [], "%d of %d files: %s" % (len(differ), count, json.dumps(differ[:3])[:600])
