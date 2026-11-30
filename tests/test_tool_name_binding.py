# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""An approval runs only the tool it was asked for.

The signed act names the act type, never the gateway's tool name (no wire change here). The finding: with two
gateway tools registered to one act type, an approval obtained by calling tool A passed a call to tool B through
(``payouts-prod___payments_refund_send``). Now:

* two tool names that map to one act type are refused when the registry is built (``register``, ``from_seed``,
  and so the entry points' ``REQUISITION_TOOLS``), naming both tools;
* at forward time the tool called must be the tool the proposal was filed for (the store keeps it): a store shared
  by two configurations, one binding the act type to tool A and the other to tool B, does not let B use A's approval.
"""

import copy
import json

import pytest

from requisition_aws.interceptor import Interceptor
from requisition_aws import interceptor as icp
from requisition_aws.registry import ToolRegistry

from .conftest import ACT_TYPE
from .test_canonical import SEED_SCHEMA
from .test_gate_rules import env_for
from .test_interceptor import body_of, event

TOOL_A = "refunds___payments_refund_send"
TOOL_B = "payouts-prod___payments_refund_send"


def call(ic, tool, rpc_id):
    ev = copy.deepcopy(event("request_tools_call_refund.json"))
    body = ev["mcp"]["gatewayRequest"]["body"]
    body["params"]["name"], body["id"] = tool, rpc_id
    ev["mcp"]["rawGatewayRequest"]["body"] = json.dumps(body)
    return ic.handle(ev)


def test_two_tool_names_on_one_act_type_are_refused_at_registration():
    reg = ToolRegistry()
    reg.register(TOOL_A, ACT_TYPE, SEED_SCHEMA)
    with pytest.raises(ValueError) as error:
        reg.register(TOOL_B, ACT_TYPE, SEED_SCHEMA)
    assert TOOL_A in str(error.value) and TOOL_B in str(error.value)
    assert reg.names() == [TOOL_A]


def test_the_interceptor_refuses_to_start_on_a_tool_map_with_two_names_for_one_act_type(fake, tmp_path):
    with pytest.raises(ValueError) as error:
        icp.from_env(env_for(fake, tmp_path, REQUISITION_TOOLS=json.dumps({TOOL_A: ACT_TYPE, TOOL_B: ACT_TYPE})))
    assert TOOL_A in str(error.value) and TOOL_B in str(error.value)
    assert icp.from_env(env_for(fake, tmp_path, REQUISITION_TOOLS=json.dumps({TOOL_A: ACT_TYPE}))).registry.names() == [TOOL_A]


def test_an_approval_for_tool_a_does_not_pass_tool_b_through_a_shared_store(gate, fake):
    reg_a, reg_b = ToolRegistry(), ToolRegistry()
    reg_a.register(TOOL_A, ACT_TYPE, SEED_SCHEMA)
    reg_b.register(TOOL_B, ACT_TYPE, SEED_SCHEMA)
    ic_a = Interceptor(gate, reg_a, gateway_id="gw-fixture-0001", agent_name="agentcore-gateway")
    ic_b = Interceptor(gate, reg_b, gateway_id="gw-fixture-0001", agent_name="agentcore-gateway")
    first = call(ic_a, TOOL_A, 1)
    fake.approve(body_of(first)["result"]["_meta"]["requisition"]["request_id"])
    out = call(ic_b, TOOL_B, 2)
    assert "transformedGatewayRequest" not in out["mcp"], "tool B passed through on tool A's approval"
    assert fake.spent == set()
    out = call(ic_a, TOOL_A, 3)  # the positive control: tool A, approved, passes once
    assert out["mcp"]["transformedGatewayRequest"]["body"]["params"]["name"] == TOOL_A
    assert len(fake.spent) == 1
