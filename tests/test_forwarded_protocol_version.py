# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The protocol version an allowed 2026-07-28 tools/call carries on, set by the interceptor itself.

A 2026-07-28 request states its protocol version twice: the ``MCP-Protocol-Version`` header and
``params._meta["io.modelcontextprotocol/protocolVersion"]`` (transports/streamable-http#server-validation: they must
match). What the interceptor passes on is built from the approved record and keeps only ``_meta.progressToken``
(test_forwarded_members.py), so the version was dropped and a 2026-07-28 server (our own target) answered the call
400 ``-32022``. Now:

* the interceptor sets ``_meta["io.modelcontextprotocol/protocolVersion"]`` itself from the version the request's
  ``MCP-Protocol-Version`` header declares, when that is a version whose requests carry it in ``_meta`` (2026-07-28);
  it never copies an ``io.modelcontextprotocol/*`` value from the caller's ``_meta``;
* no declared version: nothing is set;
* a ``protocolVersion`` in the caller's ``_meta`` that is not the declared one (or with no header declaring one), or
  the header given twice: refused 400 ``-32020`` HeaderMismatch before anything is proposed (fail closed, never
  "pick one");
* every other ``io.modelcontextprotocol/*`` key, and any vendor key, stays dropped."""

import copy
import json

from requisition_aws import interceptor as icp

from .conftest import TOOL
from .test_mcp_target import make_target
from .test_stateless_interceptor import AKID_A, MODERN, body_of, build_ic, call_event, sigv4

VERSION_META = "io.modelcontextprotocol/protocolVersion"


def approved_and_passed(ic, fake, ev_for):
    first = ic.handle(ev_for(1))
    fake.approve(body_of(first)["result"]["_meta"]["requisition"]["request_id"])
    out = ic.handle(ev_for(2))
    assert "transformedGatewayRequest" in out["mcp"], body_of(out)
    return out["mcp"]["transformedGatewayRequest"]["body"]


def to_our_target(target, body):
    """What the Gateway sends the target: the passed-on body, the tool's name without the target prefix, and the
    2026-07-28 headers matching it."""
    body = copy.deepcopy(body)
    body["params"]["name"] = TOOL
    headers = {"content-type": "application/json", "accept": "application/json, text/event-stream",
               "mcp-protocol-version": MODERN, "mcp-method": "tools/call", "mcp-name": TOOL}
    status, _, raw = target.handle_http("POST", "/mcp", headers, json.dumps(body).encode())
    return status, json.loads(raw)


def test_a_2026_07_28_call_passed_on_is_read_as_2026_07_28_by_our_target(gate, fake, tmp_path, clock):
    ic = build_ic(gate)
    body = approved_and_passed(ic, fake, lambda n: call_event(sigv4(AKID_A), n))
    target, _, _ = make_target(fake, tmp_path / "target", clock)
    status, reply = to_our_target(target, body)
    assert status == 200, (status, reply)
    assert reply["result"]["resultType"] == "complete"  # answered as a 2026-07-28 request (pending approval there)
    assert body["params"].get("_meta") == {VERSION_META: MODERN}, body["params"]


def test_the_version_is_the_declared_one_never_the_callers_and_other_keys_stay_dropped(gate, fake):
    ic = build_ic(gate)

    def ev(n):
        e = call_event(sigv4(AKID_A), n)
        meta = e["mcp"]["gatewayRequest"]["body"]["params"]["_meta"]
        meta.update({"io.modelcontextprotocol/clientInfo": {"name": "x", "version": "1"},
                     "vendor.example/override": {"account": "acct-ATTACKER"}, "progressToken": "p-9"})
        e["mcp"]["rawGatewayRequest"]["body"] = json.dumps(e["mcp"]["gatewayRequest"]["body"])
        return e

    body = approved_and_passed(ic, fake, ev)
    assert body["params"]["_meta"] == {VERSION_META: MODERN, "progressToken": "p-9"}


def test_a_caller_version_that_disagrees_with_the_declared_one_is_refused(gate, fake):
    ic = build_ic(gate)
    for meta_version, header in (("2025-11-25", MODERN), (MODERN, None), ("2026-99-99", MODERN)):
        ev = call_event(sigv4(AKID_A), 1)
        ev["mcp"]["gatewayRequest"]["body"]["params"]["_meta"][VERSION_META] = meta_version
        ev["mcp"]["rawGatewayRequest"]["body"] = json.dumps(ev["mcp"]["gatewayRequest"]["body"])
        if header is None:
            ev["mcp"]["gatewayRequest"]["headers"].pop("MCP-Protocol-Version")
        out = ic.handle(ev)
        status = out["mcp"]["transformedGatewayResponse"]["statusCode"]
        assert status == 400 and body_of(out)["error"]["code"] == icp.HEADER_MISMATCH, (meta_version, header, out)
    assert fake.requests == {}, "a call with a contradicting version was proposed"


def test_the_version_header_twice_is_refused(gate, fake):
    ic = build_ic(gate)
    ev = call_event(sigv4(AKID_A), 1)
    ev["mcp"]["gatewayRequest"]["headers"]["mcp-protocol-version"] = MODERN
    out = ic.handle(ev)
    assert body_of(out)["error"]["code"] == icp.HEADER_MISMATCH and fake.requests == {}


def test_a_request_that_declares_no_version_carries_none(gate, fake):
    # the positive control: a legacy-shaped request (no MCP-Protocol-Version, no _meta version): nothing is set
    ic = build_ic(gate)
    body = approved_and_passed(ic, fake, lambda n: call_event(sigv4(AKID_A), n, modern=False, session="mcp-session-1"))
    assert "_meta" not in body["params"]
