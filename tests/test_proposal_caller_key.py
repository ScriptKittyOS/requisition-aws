# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The proposal store is keyed on (the verified caller, act_hash), never on act_hash alone.

The TypeScript adapter's finding: proposals keyed on ``act_hash`` alone let caller B adopt caller A's approved proposal.
In Python ``gate.py``/``store.py`` (the port source) keyed proposals on ``act_hash`` alone too. Under a verified
caller source the act hash already differs per caller (the signed ``session`` is derived from the caller key), so
the key on the caller is defence in depth there; it is what the store promises for every form. A row a 0.2.0 store
holds (keyed on ``act_hash`` alone) is matched by no caller after the upgrade: fail closed, the approval is asked
for again."""

import copy

from requisition_aws import canonical
from requisition_aws.caller import caller_session
from requisition_aws.gate import arguments_object
from requisition_aws.interceptor import Interceptor
from requisition_aws.registry import ToolRegistry

from .conftest import ACT_TYPE
from .test_canonical import SEED_SCHEMA
from .test_interceptor import GATEWAY_TOOL, body_of, event, with_id


def args_obj(**over):
    tool_args = {"amount_minor": 1250, "currency": "USD", "account": "acct-7781", "reason": "duplicate charge"}
    tool_args.update(over)
    return arguments_object("refund-agent", "s-1", ACT_TYPE, tool_args)


def posts(fake, path):
    return sum(1 for m, p in fake.calls if m == "POST" and p == path)


def test_one_caller_finds_its_own_proposal_and_another_caller_files_its_own(gate, fake):
    args = args_obj()
    first = gate.file_or_find(ACT_TYPE, args, caller="caller-A")
    again = gate.file_or_find(ACT_TYPE, args, caller="caller-A")  # the positive control: deduplicated
    assert again.request_id == first.request_id and posts(fake, "/v1/sanction-requests") == 1
    fake.approve(first.request_id)
    other = gate.file_or_find(ACT_TYPE, args, caller="caller-B")  # byte-identical arguments, another caller
    assert other.request_id != first.request_id and other.status == "pending"
    assert posts(fake, "/v1/sanction-requests") == 2


def test_a_proposal_row_from_0_2_0_keyed_without_a_caller_is_matched_by_no_caller(gate, fake, store):
    # the interceptor's arguments object for the fixture's caller (sigv4, its Mcp-Session-Id) and tool arguments
    ev = event("request_tools_call_refund.json")
    tool_args = ev["mcp"]["gatewayRequest"]["body"]["params"]["arguments"]
    session = caller_session("sigv4:AKIAFIXTURENOTREAL01", "mcp-session-0b1c2d3e")
    args = arguments_object("agentcore-gateway", session, ACT_TYPE, copy.deepcopy(tool_args))
    act_hash = canonical.act_hash(ACT_TYPE, args)
    # a 0.2.0 store: the proposal filed and approved, its row keyed on act_hash alone
    old_request = gate.client.propose(ACT_TYPE, args)["request_id"]
    assert store.compare_and_set("proposals", act_hash, None, {"state": "filed", "act_type": ACT_TYPE,
                                                               "request_id": old_request, "filed_at": 0})
    fake.approve(old_request)
    reg = ToolRegistry()
    reg.register(GATEWAY_TOOL, ACT_TYPE, SEED_SCHEMA)
    ic = Interceptor(gate, reg, gateway_id="gw-fixture-0001", agent_name="agentcore-gateway")
    out = ic.handle(with_id(ev, 7))
    assert "transformedGatewayRequest" not in out["mcp"], "the 0.2.0 row was matched: its approval passed a call"
    meta = body_of(out)["result"]["_meta"]["requisition"]
    assert meta["status"] == "pending" and meta["request_id"] != old_request
    assert fake.spent == set()
