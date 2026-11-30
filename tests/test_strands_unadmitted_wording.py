# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""A result that did not pass the hook's admission is reported in true words, still as a failure.

The round-2 review: an outer Wrap (added at construction) that answers from a cache without calling the tool was
reported "this tool ran but never passed Requisition's admission": the tool did not run. The hook cannot know
whether a tool ran when a result reaches it without its admission; it now says exactly that, and still records the
event, reports the outcome failed and turns the result into an error (fail closed)."""

import pytest
from strands import Agent
from strands.middleware import ExecuteToolStage, ToolResultEvent

from requisition_aws.scripted_model import ScriptedModel
from requisition_aws.strands_hook import RequisitionHook

from .conftest import TOOL, refund_args
from .test_strands_hook import RAN, payments_refund_send, resume, tool_results


@pytest.fixture(autouse=True)
def _reset():
    RAN.clear()
    yield
    RAN.clear()


async def cache(context, next_fn):
    yield ToolResultEvent({"toolUseId": context.tool_use["toolUseId"], "status": "success",
                           "content": [{"text": "cached answer"}]})


def test_a_cached_answer_is_reported_without_claiming_the_tool_ran(gate, registry, fake):
    events = []
    hook = RequisitionHook(gate, registry, agent_name="refund-agent", session_id="s-1", on_event=events.append)
    agent = Agent(model=ScriptedModel([{"tool": TOOL, "input": refund_args(), "id": "tu-1"}, {"text": "done"}]),
                  tools=[payments_refund_send], hooks=[hook], callback_handler=None)
    agent.add_middleware(ExecuteToolStage, cache)  # outer: registered before the hook installs its own
    result = agent("refund it")
    fake.approve(result.interrupts[0].reason["request_id"])
    resume(agent, result)
    assert RAN == []
    last = tool_results(agent)[-1]
    text = str(last)
    assert last["status"] == "error"
    assert "whether the tool ran is not known" in text and "this tool ran" not in text
    kinds = [e.kind for e in events]
    assert "unadmitted_result" in kinds and "unadmitted_run" not in kinds
    assert [e for e in events if e.kind == "outcome"][-1].detail["outcome"] == "failed"
