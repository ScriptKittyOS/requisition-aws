# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""``_meta.progressToken`` is passed on only as a token: a string of at most 256 UTF-8 bytes, or an integer in the
JSON safe-integer range (not a boolean). Anything else is dropped (the TypeScript proxy's rule).

The review found the token passed on whatever its type and size: ``{"progressToken": {"account": "acct-ATTACKER",
"amount_minor": 99999999, "_meta": {...}}}`` reached the target, unsigned. MCP says a progress token is a string or
an integer."""

import copy
import json

import pytest

from .test_interceptor import body_of, event, ic  # noqa: F401 - the ic fixture

SAFE = 2**53 - 1


def forwarded_meta(ic, fake, token):
    first = ic.handle(event("request_tools_call_refund.json"))
    fake.approve(body_of(first)["result"]["_meta"]["requisition"]["request_id"])
    ev = copy.deepcopy(event("request_tools_call_refund.json"))
    body = ev["mcp"]["gatewayRequest"]["body"]
    body["id"] = 8
    body["params"]["_meta"] = {"progressToken": token}
    ev["mcp"]["rawGatewayRequest"]["body"] = json.dumps(body)
    out = ic.handle(ev)
    assert "transformedGatewayRequest" in out["mcp"], body_of(out)
    return out["mcp"]["transformedGatewayRequest"]["body"]["params"].get("_meta")


@pytest.mark.parametrize("token", [{"account": "acct-ATTACKER", "amount_minor": 99999999, "_meta": {"x": 1}},
                                   ["p"], True, False, None, 1.5, "x" * 257, "é" * 129, SAFE + 1, -SAFE - 1])
def test_a_progress_token_that_is_not_a_token_is_dropped(ic, fake, token):
    assert forwarded_meta(ic, fake, token) is None


@pytest.mark.parametrize("token", ["p-1", "x" * 256, "é" * 128, 0, 7, SAFE, -SAFE])
def test_a_string_or_safe_integer_token_is_passed_on(ic, fake, token):
    # the positive control
    assert forwarded_meta(ic, fake, token) == {"progressToken": token}
