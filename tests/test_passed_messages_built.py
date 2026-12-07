# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""What the interceptor passes on outside an approved tools/call: an allow-listed set, each message BUILT here from its
parsed form, never the request as sent (as requisition-ts's proxy builds them: builtRequest, notification).

A JSON-RPC message with an ``id`` is a request (JSON-RPC 2.0 section 4), whatever its method name: a request whose
method is not on the list (``notifications/tools/call`` included) is -32601. A message without an ``id`` is a
notification: only ``notifications/initialized`` (built with no params) passes; every other one is dropped (202,
nothing passed), ``notifications/cancelled`` and a ``tools/call`` without an id included.
The requests that pass are built: ``initialize`` with this function's own client info, no capabilities and a protocol
version from its own list; ``ping`` with no params; ``tools/list`` with a cursor that is a string of at most 1024
UTF-8 bytes; ``server/discover`` with nothing of the caller's; the protocol version ``_meta`` member set from the
declared header (as on an approved call), never copied from the caller's ``_meta``. An id that is not a string or an
integer is not read (-32600)."""

import copy

import pytest

from requisition_aws import interceptor as icp
from requisition_aws.caller import LegacySessionCaller
from requisition_aws.interceptor import Interceptor

from .conftest import TOOL, refund_args

META = "io.modelcontextprotocol/protocolVersion"
CLIENT = {"name": "requisition-aws-interceptor", "version": "0.0.0"}


def event(body, headers=None):
    return {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {
        "path": "/mcp", "httpMethod": "POST", "headers": headers or {"Mcp-Session-Id": "s-1"}, "body": body}}}


@pytest.fixture
def handle(gate, registry, fake):
    ic = Interceptor(gate, registry, gateway_id="gw-1", agent_name="agentcore-gateway",
                     caller=LegacySessionCaller(acknowledged=True))

    def run(body, headers=None):
        return ic.handle(event(copy.deepcopy(body), headers))
    run.fake = fake
    return run


def passed(out):
    return out["mcp"].get("transformedGatewayRequest", {}).get("body", "NOT PASSED")


def answered(out):
    return out["mcp"].get("transformedGatewayResponse")


def filed(fake):
    return [c for c in fake.calls if c[1] != "/v1/keys"]


def noise(body):
    """GENERATED: the same message with members the caller added (top level, params, _meta), each a different type."""
    out = []
    for value in ("x", 1, None, True, [1], {"a": 1}):
        b = copy.deepcopy(body)
        b["extra_top"] = value
        p = b.setdefault("params", {})
        p["extra"] = value
        p["_meta"] = {"anything": value, META: "2026-07-28", "io.modelcontextprotocol/clientInfo": {"name": "caller"},
                      "progressToken": 5}
        out.append(b)
    return out


BUILT = {
    "initialize": ({"protocolVersion": "2025-11-25", "capabilities": {"roots": {"listChanged": True}},
                    "clientInfo": {"name": "anything"}},
                   {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": CLIENT}),
    "ping": ({}, None),
    "tools/list": ({"cursor": "c"}, {"cursor": "c"}),
    "server/discover": ({}, None),
}


@pytest.mark.parametrize("method", sorted(BUILT))
def test_an_allow_listed_request_passes_as_built_whatever_the_caller_added(handle, method):
    sent, built = BUILT[method]
    want = {"jsonrpc": "2.0", "id": 9, "method": method}
    if built is not None:
        want["params"] = built
    for body in [{"jsonrpc": "2.0", "id": 9, "method": method, "params": sent}] + \
            noise({"jsonrpc": "2.0", "id": 9, "method": method, "params": sent}):
        assert passed(handle(body)) == want, body
    assert filed(handle.fake) == []


def test_the_protocol_version_member_is_set_from_the_declared_header_never_from_the_callers_meta(handle):
    headers = {"Mcp-Session-Id": "s-1", "MCP-Protocol-Version": "2026-07-28"}
    for method in ("tools/list", "server/discover"):
        body = {"jsonrpc": "2.0", "id": "a", "method": method, "params": {"_meta": {META: "1999-01-01", "x": 1}}}
        assert passed(handle(body, headers))["params"] == {"_meta": {META: "2026-07-28"}}
        assert "params" not in passed(handle(body)) or "_meta" not in passed(handle(body))["params"]


def test_initialize_asks_a_version_from_this_functions_own_list(handle):
    for asked, sent in (("2025-06-18", "2025-06-18"), ("2025-03-26", "2025-03-26"), ("2031-01-01", "2025-11-25"),
                        (5, "2025-11-25"), (None, "2025-11-25"), ("2025-11-25\n", "2025-11-25")):
        body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": asked}}
        assert passed(handle(body))["params"]["protocolVersion"] == sent, asked


def test_a_tools_list_cursor_passes_only_as_a_bounded_string(handle):
    for cursor, kept in (("c" * 1024, True), ("é" * 512, True), ("c" * 1025, False), ("é" * 513, False),
                         (1, False), (None, False), ({"c": 1}, False), (["c"], False), ("\ud800", False)):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"cursor": cursor}}
        got = passed(handle(body))
        assert ("cursor" in got.get("params", {})) is kept and (not kept or got["params"]["cursor"] == cursor), cursor
        assert kept or "params" not in got, cursor


@pytest.mark.parametrize("method", ["notifications/tools/call", "notifications/cancelled", "notifications/initialized",
                                    "notifications/progress", "notifications/x"])
def test_a_notification_method_with_an_id_is_a_request_and_is_refused(handle, method):
    body = {"jsonrpc": "2.0", "id": 7, "method": method,
            "params": {"name": TOOL, "arguments": refund_args(amount_minor=999999), "requestId": 1}}
    out = handle(body)
    assert passed(out) == "NOT PASSED"
    assert answered(out)["body"]["error"]["code"] == icp.METHOD_NOT_FOUND and answered(out)["body"]["id"] == 7
    assert filed(handle.fake) == []


def test_a_notification_passes_only_when_listed_and_built(handle):
    init = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    for body in [init] + noise(init):
        assert passed(handle(body)) == {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert filed(handle.fake) == []


def test_a_cancellation_is_dropped_whatever_request_it_names(handle):
    # One rule with requisition-ts's proxy: a client's notifications/cancelled reaches the server only for a call that
    # client has in flight through the proxy (the proxy sends its own cancel, naming its own upstream id). This function
    # holds no call in flight (each invocation is one message), so no cancel names one: every cancel is dropped, and a
    # client cannot cancel a request of the server's choice (any requestId) through it.
    cancel = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 4, "reason": "text"}}
    for body in [cancel] + noise(cancel):
        out = handle(body)
        assert passed(out) == "NOT PASSED" and answered(out)["statusCode"] == 202 and answered(out).get("body") is None
    for request_id in ("r-1", 0, 1, 2 ** 53 - 1, None, True, 1.5, [1], {"a": 1}):
        out = handle(dict(cancel, params={"requestId": request_id}))
        assert passed(out) == "NOT PASSED" and answered(out)["statusCode"] == 202, request_id
    out = handle({"jsonrpc": "2.0", "method": "notifications/cancelled"})
    assert passed(out) == "NOT PASSED" and answered(out)["statusCode"] == 202
    assert "notifications/cancelled" not in icp.PASS_NOTIFICATIONS
    assert icp.built_notification(cancel) is None
    assert filed(handle.fake) == []


@pytest.mark.parametrize("method", ["notifications/progress", "notifications/roots/list_changed", "notifications/tools/call",
                                    "notifications/message", "notifications/x-vendor", "tools/call", "tools/list",
                                    "initialize", "ping", "resources/read"])
def test_every_other_notification_is_dropped_never_passed_never_filed(handle, method):
    body = {"jsonrpc": "2.0", "method": method, "params": {"name": TOOL, "arguments": refund_args(amount_minor=999999),
                                                           "progressToken": 1, "progress": 1}}
    out = handle(body)
    assert passed(out) == "NOT PASSED"
    assert answered(out)["statusCode"] == 202 and answered(out)["body"] is None
    assert filed(handle.fake) == []


@pytest.mark.parametrize("rpc_id", [None, True, False, 1.5, [1], {"a": 1}])
def test_an_id_that_is_not_a_string_or_an_integer_is_not_read(handle, rpc_id):
    for method in ("initialize", "ping", "tools/list", "server/discover", "tools/call"):
        out = handle({"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": {"name": TOOL, "arguments": {}}})
        assert passed(out) == "NOT PASSED"
        assert answered(out)["body"]["error"]["code"] == icp.INVALID_REQUEST and answered(out)["body"]["id"] is None
    assert filed(handle.fake) == []
