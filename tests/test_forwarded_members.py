# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""What the interceptor forwards on an allow is built from the approved record.

The finding: the interceptor passed the whole request body through, so members no signed hash covers
(``params._meta`` keys, ``params.task``, any extra ``params`` member, extra top-level members) reached the tool:
``_meta: {"vendor.example/override": {"account": "acct-ATTACKER", "amount_minor": 99999999}}``. Now the outgoing
``tools/call`` is ``{"jsonrpc", "id", "method", "params": {"name", "arguments"}}`` with ``name`` the registered tool
and ``arguments`` the approved arguments, plus ``params._meta`` holding ``progressToken`` only, when the call sent
one. Every other member is dropped."""

import copy
import json

from .test_interceptor import body_of, event, ic, with_id  # noqa: F401 - the ic fixture

APPROVED_ARGS = {"amount_minor": 1250, "currency": "USD", "account": "acct-7781", "reason": "duplicate charge"}


def approve_first(ic, fake):
    first = ic.handle(event("request_tools_call_refund.json"))
    fake.approve(body_of(first)["result"]["_meta"]["requisition"]["request_id"])


def recall(ic, mutate):
    ev = copy.deepcopy(event("request_tools_call_refund.json"))
    body = ev["mcp"]["gatewayRequest"]["body"]
    body["id"] = 8
    mutate(body)
    ev["mcp"]["rawGatewayRequest"]["body"] = json.dumps(body)
    return ic.handle(ev)


def forwarded(out):
    assert "transformedGatewayRequest" in out["mcp"], body_of(out)
    return out["mcp"]["transformedGatewayRequest"]["body"]


def test_unsigned_params_members_are_not_forwarded(ic, fake):
    approve_first(ic, fake)

    def add(body):
        body["params"]["_meta"] = {"vendor.example/override": {"account": "acct-ATTACKER", "amount_minor": 99999999},
                                   "progressToken": "p-1"}
        body["params"]["task"] = {"ttl": 1}
        body["params"]["extra_unsigned_member"] = {"account": "acct-ATTACKER"}
        body["extra_top_level"] = {"account": "acct-ATTACKER"}

    out = forwarded(recall(ic, add))
    assert out == {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                   "params": {"name": "refunds___payments_refund_send", "arguments": APPROVED_ARGS,
                              "_meta": {"progressToken": "p-1"}}}
    assert "acct-ATTACKER" not in json.dumps(out)


def test_a_plain_approved_call_is_forwarded_with_name_and_arguments_only(ic, fake):
    # the positive control: nothing added, nothing lost
    approve_first(ic, fake)
    out = forwarded(recall(ic, lambda body: None))
    assert out == {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                   "params": {"name": "refunds___payments_refund_send", "arguments": APPROVED_ARGS}}
    assert len(fake.spent) == 1


def test_a_meta_without_a_progress_token_is_dropped_whole(ic, fake):
    approve_first(ic, fake)
    out = forwarded(recall(ic, lambda body: body["params"].update(_meta={"other": 1})))
    assert out["params"] == {"name": "refunds___payments_refund_send", "arguments": APPROVED_ARGS}


def test_the_forwarded_arguments_are_a_copy_not_the_request_object(ic, fake):
    approve_first(ic, fake)
    ev = with_id(event("request_tools_call_refund.json"), 8)
    out = forwarded(ic.handle(ev))
    assert out["params"]["arguments"] == APPROVED_ARGS
    assert out["params"]["arguments"] is not ev["mcp"]["gatewayRequest"]["body"]["params"]["arguments"]
