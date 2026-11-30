# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""A second interrupting hook does not break the approved call; a differing re-staging is still refused.

The round-2 review: the hook refused any second staging for a tool use id. An app with a second approval hook that
interrupts AFTER Requisition staged the call (a common HITL pattern) resumes with the same tool use id, so the
re-staging was refused and the approved call never ran (the execute already happened: the approval was gone). Now a
re-staging IDENTICAL to the unused one (same statement, tool name, tool object, typed-JSON-equal input) replaces it;
a differing one is still refused and recorded. The approved call runs at most once either way (the claim)."""

import types

import pytest
from strands import Agent
from strands.hooks import AfterToolCallEvent, BeforeToolCallEvent, HookProvider

from requisition_aws.gate import arguments_object
from requisition_aws.scripted_model import ScriptedModel
from requisition_aws.strands_hook import RequisitionHook

from .conftest import TOOL, refund_args
from .test_strands_hook import RAN, payments_refund_send, tool_results


@pytest.fixture(autouse=True)
def _reset():
    RAN.clear()
    yield
    RAN.clear()


class SecondApproval(HookProvider):
    """Another approval hook of the app, registered after Requisition's: it asks its own human once, after
    Requisition's hook staged the call."""

    def __init__(self, events):
        self.events, self.asked = events, 0

    def register_hooks(self, registry, **kw):
        registry.add_callback(BeforeToolCallEvent, self.before)

    def before(self, event):
        if any(e.kind == "allowed" for e in self.events) and self.asked < 1:
            self.asked += 1
            event.interrupt("second_approval", reason={"ask": "manager"})


class RetryTwice(HookProvider):
    def __init__(self):
        self.n = 0

    def register_hooks(self, registry, **kw):
        registry.add_callback(AfterToolCallEvent, self.after)

    def after(self, event):
        if self.n < 2:
            self.n += 1
            event.retry = True


def drive(agent, fake, rounds=4):
    result = agent("refund it")
    while result.stop_reason == "interrupt" and rounds:
        rounds -= 1
        for i in result.interrupts:
            if isinstance(i.reason, dict) and "request_id" in i.reason:
                fake.approve(i.reason["request_id"])
        result = agent([{"interruptResponse": {"interruptId": i.id, "response": "ok"}} for i in result.interrupts])
    return result


def test_a_second_interrupting_hook_then_resume_runs_the_approved_call_once(gate, registry, fake):
    events = []
    hook = RequisitionHook(gate, registry, agent_name="refund-agent", session_id="s-1", on_event=events.append)
    agent = Agent(model=ScriptedModel([{"tool": TOOL, "input": refund_args(), "id": "tu-1"}, {"text": "done"}]),
                  tools=[payments_refund_send], hooks=[hook, SecondApproval(events), RetryTwice()],
                  callback_handler=None)
    drive(agent, fake)
    assert RAN == [refund_args()], f"the approved call ran {len(RAN)} time(s)"  # once: not zero, never twice
    assert "staging_refused" not in [e.kind for e in events]


def test_a_differing_re_staging_is_still_refused_and_recorded(gate, registry, fake):
    args = arguments_object("refund-agent", "s-1", "payments.refund_send", refund_args())
    s = gate.file_or_find("payments.refund_send", args, caller=["strands", "refund-agent", "s-1"], tool_name=TOOL)
    fake.approve(s.request_id)
    s = gate.read(s, args)
    d = gate.execute(s, args, "k-1")
    events = []
    hook = RequisitionHook(gate, registry, agent_name="refund-agent", session_id="s-1", on_event=events.append)
    tool = object()

    def event(**over):
        tool_use = {"toolUseId": "tu-1", "name": TOOL, "input": refund_args(), **over}
        return types.SimpleNamespace(tool_use=tool_use, cancel_tool=False, selected_tool=over.pop("tool", tool))

    first, same = event(), event()
    hook._admit(first, s.statement_id, d)
    hook._admit(same, s.statement_id, d)  # identical: replaces, not refused
    assert same.cancel_tool is False and "staging_refused" not in [e.kind for e in events]
    other_input = event(input=refund_args(amount_minor=1))
    hook._admit(other_input, s.statement_id, d)
    assert "unused staging" in other_input.cancel_tool
    other_tool = types.SimpleNamespace(tool_use={"toolUseId": "tu-1", "name": TOOL, "input": refund_args()},
                                       cancel_tool=False, selected_tool=object())
    hook._admit(other_tool, s.statement_id, d)
    assert "unused staging" in other_tool.cancel_tool
    typed = event(input={**refund_args(), "amount_minor": 1250.0})  # 1250.0 is not 1250 (typed JSON)
    hook._admit(typed, s.statement_id, d)
    assert "unused staging" in typed.cancel_tool
    assert [e.kind for e in events].count("staging_refused") == 3
    assert hook._staged["tu-1"]["input"] == refund_args()
