# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""An approval is spent only by the caller who asked for it.

The rule: the caller identity comes from a verified source by default (the interceptor: ``sigv4``); the target
requires a caller header, which it does not verify (the interceptor sets it; test_target_caller_header.py). The unverified ``legacy_session`` source (the raw ``Mcp-Session-Id`` text, or the target's one
configured session) starts only with ``REQUISITION_ALLOW_LEGACY_SESSION_CALLER`` exactly ``1``, and then says so at
WARNING on every start.

The finding: under the old default ``legacy_session`` a second caller, holding another credential but
sending the same ``Mcp-Session-Id`` text, passed the first caller's approved call through, and the first caller's
own re-call was then told to wait for a new approval."""

import copy
import json

import pytest

from requisition_aws import interceptor as icp
from requisition_aws import mcp_target, settings
from requisition_aws.caller import LegacySessionCaller, SigV4Caller
from requisition_aws.interceptor import Interceptor
from requisition_aws.mcp_target import Ledger, McpTarget, refund_tool
from requisition_aws.registry import ToolRegistry

from .conftest import ACT_TYPE, TOOL
from .test_canonical import SEED_SCHEMA
from .test_gate_rules import env_for
from .test_interceptor import GATEWAY_TOOL, body_of, event, with_id

ACK = "REQUISITION_ALLOW_LEGACY_SESSION_CALLER"
AUTH_A = ("AWS4-HMAC-SHA256 Credential=AKIAFIXTURENOTREAL01/20261109/us-west-2/bedrock-agentcore/aws4_request, "
          "SignedHeaders=host, Signature=00")
AUTH_B = AUTH_A.replace("AKIAFIXTURENOTREAL01", "AKIAFIXTURENOTREAL0C")


def as_caller(ev, authorization, rpc_id):
    ev = with_id(copy.deepcopy(ev), rpc_id)
    ev["mcp"]["gatewayRequest"]["headers"]["Authorization"] = authorization
    return ev


def passed(out):
    return "transformedGatewayRequest" in out["mcp"]


def text_of(out):
    body = body_of(out)
    return body["result"]["content"][0]["text"] if "result" in body else body["error"]["message"]


@pytest.fixture
def default_ic(gate):
    reg = ToolRegistry()
    reg.register(GATEWAY_TOOL, ACT_TYPE, SEED_SCHEMA)
    return Interceptor(gate, reg, gateway_id="gw-fixture-0001", agent_name="agentcore-gateway")  # no caller given


# --- the interceptor ---------------------------------------------------------------------------------------------


def test_the_interceptor_built_without_a_caller_uses_a_verified_source(default_ic):
    assert isinstance(default_ic.caller, SigV4Caller)


def test_the_interceptor_from_env_defaults_to_the_verified_sigv4_source(fake, tmp_path):
    assert icp.from_env(env_for(fake, tmp_path)).caller.source == "sigv4"


def test_a_second_caller_with_the_same_session_text_does_not_spend_the_first_callers_approval(default_ic, fake):
    # the finding's case against the default: caller B sends another credential and caller A's Mcp-Session-Id
    ev = event("request_tools_call_refund.json")
    first = default_ic.handle(as_caller(ev, AUTH_A, 7))
    request_a = body_of(first)["result"]["_meta"]["requisition"]["request_id"]
    fake.approve(request_a)
    out_b = default_ic.handle(as_caller(ev, AUTH_B, "caller-B-rpc-77"))
    assert not passed(out_b), "caller B passed caller A's approved call through"
    assert body_of(out_b)["result"]["_meta"]["requisition"]["request_id"] != request_a
    assert fake.spent == set(), "caller B spent caller A's statement"
    # the positive control: caller A's own re-call passes, once
    out_a = default_ic.handle(as_caller(ev, AUTH_A, 8))
    assert passed(out_a), text_of(out_a)
    assert len(fake.spent) == 1


def test_legacy_session_refuses_to_start_without_the_acknowledgement(fake, tmp_path):
    for over in ({}, {ACK: "0"}):
        with pytest.raises(settings.SettingError) as error:
            icp.from_env(env_for(fake, tmp_path, REQUISITION_CALLER_SOURCE="legacy_session", **over))
        assert str(error.value).startswith(ACK + " "), str(error.value)


@pytest.mark.parametrize("value", ["", " 1", "1 ", "true", "yes", "TRUE", "on", "01", "2"])
def test_the_acknowledgement_is_a_switch_exactly_1_or_0(fake, tmp_path, value):
    with pytest.raises(settings.SettingError) as error:
        icp.from_env(env_for(fake, tmp_path, REQUISITION_CALLER_SOURCE="legacy_session", **{ACK: value}))
    assert str(error.value).startswith(ACK + " ")


def test_legacy_session_with_the_acknowledgement_starts_and_warns(fake, tmp_path, caplog):
    with caplog.at_level("WARNING"):
        ic = icp.from_env(env_for(fake, tmp_path, REQUISITION_CALLER_SOURCE="legacy_session", **{ACK: "1"}))
    assert ic.caller.source == "legacy_session"
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("UNVERIFIED CALLER" in w and ACK in w for w in warnings), warnings


def test_the_legacy_session_caller_is_built_only_with_the_acknowledgement():
    with pytest.raises(ValueError, match="acknowledg"):
        LegacySessionCaller()
    assert LegacySessionCaller(acknowledged=True).source == "legacy_session"


# --- the target --------------------------------------------------------------------------------------------------


def target_env(fake, tmp_path, **over):
    return env_for(fake, tmp_path, **{"REQUISITION_TOOLS": None, "REQUISITION_LEDGER": str(tmp_path / "ledger.jsonl"),
                                      **over})


def test_the_target_refuses_to_start_without_a_caller_header(fake, tmp_path):
    for over in ({}, {ACK: "0"}):
        with pytest.raises(settings.SettingError) as error:
            mcp_target.from_env(target_env(fake, tmp_path, **over))
        assert "REQUISITION_CALLER_HEADER" in str(error.value) and ACK in str(error.value)


def test_the_target_starts_with_a_caller_header(fake, tmp_path):
    target, _ = mcp_target.from_env(target_env(fake, tmp_path, REQUISITION_CALLER_HEADER="X-Requisition-Caller"))
    assert target.caller_header == "x-requisition-caller"


def test_the_target_without_a_caller_header_starts_only_acknowledged_and_warns(fake, tmp_path, caplog):
    with caplog.at_level("WARNING"):
        target, _ = mcp_target.from_env(target_env(fake, tmp_path, **{ACK: "1"}))
    assert target.caller_header is None
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("UNVERIFIED CALLER" in w and ACK in w for w in warnings), warnings


def test_the_target_is_built_without_a_caller_header_only_with_the_acknowledgement(gate, tmp_path):
    reg = ToolRegistry()
    reg.register(TOOL, ACT_TYPE, SEED_SCHEMA)
    tools = {TOOL: refund_tool(Ledger(str(tmp_path / "ledger.jsonl")))}
    with pytest.raises(ValueError, match="caller"):
        McpTarget(gate, reg, tools, target_id="t-1", agent_name="a")
    assert McpTarget(gate, reg, tools, target_id="t-1", agent_name="a",
                     allow_legacy_session_caller=True).caller_header is None
    assert McpTarget(gate, reg, tools, target_id="t-1", agent_name="a",
                     caller_header="X-Requisition-Caller").caller_header == "x-requisition-caller"


def test_the_target_does_not_give_one_callers_approval_to_another(gate, tmp_path, fake):
    # with the caller header (the default now), caller B's call with caller A's arguments and JSON-RPC id is its own
    reg = ToolRegistry()
    reg.register(TOOL, ACT_TYPE, SEED_SCHEMA)
    ledger = Ledger(str(tmp_path / "ledger.jsonl"))
    target = McpTarget(gate, reg, {TOOL: refund_tool(ledger)}, target_id="t-1", agent_name="a",
                       caller_header="X-Requisition-Caller")
    args = {"amount_minor": 1250, "currency": "USD", "account": "acct-7781", "reason": "duplicate charge"}

    def call(caller, rpc_id):
        status, reply = target.handle_message({"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
                                               "params": {"name": TOOL, "arguments": args}},
                                              {"x-requisition-caller": caller})
        return reply["result"]

    first = call("caller-A", 1)
    fake.approve(first["_meta"]["requisition"]["request_id"])
    other = call("caller-B", 2)
    assert other["isError"] is True and ledger.entries() == []
    assert other["_meta"]["requisition"]["request_id"] != first["_meta"]["requisition"]["request_id"]
    mine = call("caller-A", 2)  # the positive control
    assert mine["isError"] is False and len(ledger.entries()) == 1
