# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Every form re-checks at each call that its gate does not adopt, and the gate takes only True or False.

The round-2 review: the forms checked ``adopt_open_requests`` once, when built; setting it on the gate afterwards (or
swapping the form's gate) turned adoption on under a built form. And ``Gate(adopt_open_requests=1)`` passed the
``in (True, False)`` check (``1 == True``). Now each call refuses when its gate's ``adopt_open_requests`` is not
``False`` (nothing proposed), and the gate accepts only the bool objects."""

import pytest
from strands import Agent

from requisition_aws.gate import Gate
from requisition_aws.interceptor import Interceptor
from requisition_aws.mcp_target import Ledger, McpTarget, refund_tool
from requisition_aws.registry import ToolRegistry
from requisition_aws.scripted_model import ScriptedModel
from requisition_aws.strands_hook import RequisitionHook

from .conftest import ACT_TYPE, TOOL, refund_args
from .test_canonical import SEED_SCHEMA
from .test_interceptor import GATEWAY_TOOL, body_of, event
from .test_strands_hook import RAN, payments_refund_send, tool_results


@pytest.mark.parametrize("value", [1, 0, "true", None, 1.0])
def test_the_gate_takes_only_true_or_false(client, store, value):
    with pytest.raises(ValueError):
        Gate(client, store, approval_base_url="http://x", adopt_open_requests=value)


def requested(fake):
    return [c for c in fake.calls if c[1] != "/v1/keys"]


def test_the_interceptor_refuses_a_call_once_its_gate_adopts(gate, fake):
    reg = ToolRegistry()
    reg.register(GATEWAY_TOOL, ACT_TYPE, SEED_SCHEMA)
    ic = Interceptor(gate, reg, gateway_id="gw-1", agent_name="agentcore-gateway")
    gate.adopt_open_requests = True
    out = ic.handle(event("request_tools_call_refund.json"))
    assert "transformedGatewayRequest" not in out["mcp"] and "adopt_open_requests" in str(body_of(out))
    assert requested(fake) == []


def test_the_target_refuses_a_call_once_its_gate_adopts(gate, fake, tmp_path):
    reg = ToolRegistry()
    reg.register(TOOL, ACT_TYPE, SEED_SCHEMA)
    ledger = Ledger(str(tmp_path / "l.jsonl"))
    target = McpTarget(gate, reg, {TOOL: refund_tool(ledger)}, target_id="t", agent_name="a",
                       caller_header="X-Requisition-Caller")
    gate.adopt_open_requests = True
    _, reply = target.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": {"name": TOOL, "arguments": refund_args()}},
                                     {"x-requisition-caller": "c"})
    assert reply["result"]["isError"] is True and "adopt_open_requests" in str(reply)
    assert requested(fake) == [] and ledger.entries() == []


def test_the_strands_hook_refuses_a_call_once_its_gate_adopts(gate, registry, fake):
    RAN.clear()
    hook = RequisitionHook(gate, registry, agent_name="refund-agent", session_id="s-1")
    agent = Agent(model=ScriptedModel([{"tool": TOOL, "input": refund_args(), "id": "tu-1"}, {"text": "done"}]),
                  tools=[payments_refund_send], hooks=[hook], callback_handler=None)
    gate.adopt_open_requests = True
    agent("refund it")
    assert RAN == [] and "adopt_open_requests" in str(tool_results(agent)[-1])
    assert requested(fake) == []


def test_a_form_whose_gate_was_swapped_for_an_adopting_one_refuses(gate, fake, client, tmp_path):
    reg = ToolRegistry()
    reg.register(GATEWAY_TOOL, ACT_TYPE, SEED_SCHEMA)
    ic = Interceptor(gate, reg, gateway_id="gw-1", agent_name="agentcore-gateway")
    from requisition_aws.store import Store

    ic.gate = Gate(client, Store(str(tmp_path / "other.json")), approval_base_url="http://x", keys=gate.keys,
                   adopt_open_requests=True)
    out = ic.handle(event("request_tools_call_refund.json"))
    assert "transformedGatewayRequest" not in out["mcp"] and requested(fake) == []
