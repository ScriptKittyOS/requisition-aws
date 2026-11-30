# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The interceptor puts a caller key in the target's caller header only when it has the target's form.

The round-2 review: the interceptor wrote its caller key into the header without checking the form the target
accepts (printable ASCII, at most 512 characters, no leading or trailing space). A JWT key with a long or non-ASCII
``sub`` was refused at the target; one with CR/LF would be handed to the Gateway as a header value. Now the call is
refused at the interceptor before anything is proposed (fail closed), and the log names no value."""

import pytest

from requisition_aws import interceptor as icp
from requisition_aws.interceptor import Interceptor
from requisition_aws.registry import ToolRegistry

from .conftest import ACT_TYPE
from .test_canonical import SEED_SCHEMA
from .test_interceptor import GATEWAY_TOOL, body_of, event


class FixedCaller:
    """A verified source whose key is given (as a JWT sub would give it)."""

    source = "jwt"

    def __init__(self, key):
        self._key = key

    def key(self, headers):
        return self._key


def interceptor(gate, key):
    reg = ToolRegistry()
    reg.register(GATEWAY_TOOL, ACT_TYPE, SEED_SCHEMA)
    return Interceptor(gate, reg, gateway_id="gw-1", agent_name="agentcore-gateway", caller=FixedCaller(key))


@pytest.mark.parametrize("key", ["jwt:iss|sub:a\r\nX-Injected: 1", "jwt:iss|sub:a\nb", "jwt:iss|sub:été",
                                 "jwt:iss|sub:" + "x" * 600, "jwt:iss|sub:trailing ", "jwt:iss|sub:tab\tin"])
def test_a_caller_key_outside_the_targets_header_form_is_refused_before_proposing(gate, fake, key, caplog):
    with caplog.at_level("INFO"):
        out = interceptor(gate, key).handle(event("request_tools_call_refund.json"))
    body = body_of(out)
    assert "error" in body and body["error"]["code"] == icp.FAIL_CLOSED, body
    assert body["error"]["data"]["code"] == "caller_key_unforwardable"
    assert fake.requests == {}
    assert not any(key in r.getMessage() for r in caplog.records)


def test_a_caller_key_in_the_form_is_passed_on(gate, fake):
    # the positive control
    ic = interceptor(gate, "jwt:https://issuer.example|sub:agent-1")
    first = ic.handle(event("request_tools_call_refund.json"))
    assert "awaiting approval" in body_of(first)["result"]["content"][0]["text"]
