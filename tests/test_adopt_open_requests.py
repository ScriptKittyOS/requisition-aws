# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Adoption through the server's act-hash lookup is opt-in, and no form turns it on.

``GET /v1/sanction-requests?act_hash=`` answers every open request of the PRINCIPAL with that act hash, whoever filed
it: another gateway (another tool on the same act type), the target, another caller. The review showed two forms of
it: gateway B, tool B, passing on gateway A's approval for tool A; and the target adopting and running an interceptor
caller's approved request. Now (as the TypeScript proxy): ``Gate(adopt_open_requests=False)`` by default, and the
lookup's rows are never adopted unless it is on; when on, the gate warns once that open requests filed by any form on
this principal, other callers' included, can be adopted. The interceptor, the target and the Strands hook refuse a
gate that has it on. The lookup is still asked once, so the server's propose idempotency key is used when it has the
route (a filer that crashed mid-propose and is taken over files the same request)."""

import copy
import json

import pytest

from requisition_aws import canonical
from requisition_aws.caller import SigV4Caller
from requisition_aws.client import Client
from requisition_aws.gate import Gate, arguments_object
from requisition_aws.interceptor import Interceptor
from requisition_aws.keys import KeyRegistry
from requisition_aws.mcp_target import Ledger, McpTarget, refund_tool
from requisition_aws.registry import ToolRegistry
from requisition_aws.store import Store
from requisition_aws.strands_hook import RequisitionHook

from .conftest import ACT_TYPE, TOOL
from .fake_requisition import FakeRequisition
from .test_canonical import SEED_SCHEMA
from .test_interceptor import event

ARGS = {"amount_minor": 1250, "currency": "USD", "account": "acct-7781", "reason": "duplicate charge"}


@pytest.fixture
def lab(clock):
    server = FakeRequisition(act_types={ACT_TYPE: canonical.ArgsSchema(SEED_SCHEMA)}, now=clock.now, newer_routes=True)
    server.base_url = server.start()
    yield server
    server.stop()


def gate_for(lab, path, clock, **kw):
    client = Client(lab.base_url, lab.credential, lab.principal, timeout=5)
    return Gate(client, Store(str(path), clock=clock), approval_base_url="http://x",
                keys=KeyRegistry.from_bytes(client.keys(), accept_signers=None), clock=clock, **kw)


def interceptor_for(lab, path, clock, tool, gw):
    reg = ToolRegistry()
    reg.register(tool, ACT_TYPE, SEED_SCHEMA)
    return Interceptor(gate_for(lab, path, clock), reg, gateway_id=gw, agent_name="agentcore-gateway",
                       caller=SigV4Caller())


def call(ic, tool, rpc_id):
    ev = copy.deepcopy(event("request_tools_call_refund.json"))
    body = ev["mcp"]["gatewayRequest"]["body"]
    body["params"]["name"], body["id"] = tool, rpc_id
    ev["mcp"]["rawGatewayRequest"]["body"] = json.dumps(body)
    return ic.handle(ev)["mcp"]


def test_gateway_b_does_not_pass_on_gateway_as_approval_through_the_lookup(lab, tmp_path, clock):
    a = interceptor_for(lab, tmp_path / "a.json", clock, "refunds___payments_refund_send", "gw-A")
    b = interceptor_for(lab, tmp_path / "b.json", clock, "payouts-prod___payments_refund_send", "gw-B")
    call(a, "refunds___payments_refund_send", 1)
    for rid in list(lab.requests):
        lab.approve(rid)
    out = call(b, "payouts-prod___payments_refund_send", 2)
    assert "transformedGatewayRequest" not in out, "gateway B passed on gateway A's approval"
    assert len(lab.requests) == 2 and lab.spent == set()
    assert "transformedGatewayRequest" in call(a, "refunds___payments_refund_send", 3)  # positive control: A's own


def test_the_target_does_not_adopt_an_interceptor_callers_approval(lab, tmp_path, clock):
    ic = interceptor_for(lab, tmp_path / "ic.json", clock, "refunds___payments_refund_send", "gw-A")
    call(ic, "refunds___payments_refund_send", 1)
    for rid in list(lab.requests):
        lab.approve(rid)
    reg = ToolRegistry()
    reg.register(TOOL, ACT_TYPE, SEED_SCHEMA)
    ledger = Ledger(str(tmp_path / "ledger.jsonl"))
    target = McpTarget(gate_for(lab, tmp_path / "t.json", clock), reg, {TOOL: refund_tool(ledger)}, target_id="t-1",
                       agent_name="agentcore-gateway", caller_header="X-Requisition-Caller", session_header="X-Session")
    _, reply = target.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                      "params": {"name": TOOL, "arguments": ARGS}},
                                     {"x-requisition-caller": "sigv4:AKIAFIXTURENOTREAL01",
                                      "x-session": "mcp-session-0b1c2d3e"})
    assert ledger.entries() == [], "the target ran the interceptor caller's approved request"
    assert reply["result"]["isError"] is True and len(lab.requests) == 2


def test_adoption_is_off_by_default_and_on_only_by_name_with_a_warning(lab, tmp_path, clock, caplog):
    args = arguments_object("refund-agent", "s-1", ACT_TYPE, ARGS)
    first = gate_for(lab, tmp_path / "1.json", clock).file_or_find(ACT_TYPE, args, caller="c")
    assert gate_for(lab, tmp_path / "2.json", clock).adopt_open_requests is False
    other = gate_for(lab, tmp_path / "2.json", clock).file_or_find(ACT_TYPE, args, caller="c")
    assert other.request_id != first.request_id  # a fresh store, adoption off: files its own
    with caplog.at_level("WARNING"):
        adopting = gate_for(lab, tmp_path / "3.json", clock, adopt_open_requests=True)
    assert any("adopt" in r.getMessage() and "other callers" in r.getMessage() for r in caplog.records)
    assert adopting.file_or_find(ACT_TYPE, args, caller="c").request_id in (first.request_id, other.request_id)


def test_no_form_takes_a_gate_that_adopts(lab, tmp_path, clock):
    gate = gate_for(lab, tmp_path / "x.json", clock, adopt_open_requests=True)
    reg = ToolRegistry()
    reg.register(TOOL, ACT_TYPE, SEED_SCHEMA)
    for build in (lambda: Interceptor(gate, reg, gateway_id="gw", agent_name="a"),
                  lambda: McpTarget(gate, reg, {TOOL: refund_tool(Ledger(str(tmp_path / "l.jsonl")))}, target_id="t",
                                    agent_name="a", caller_header="X-Requisition-Caller"),
                  lambda: RequisitionHook(gate, reg, agent_name="a", session_id="s")):
        with pytest.raises(ValueError, match="adopt_open_requests"):
            build()
