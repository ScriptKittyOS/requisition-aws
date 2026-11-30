# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The target's caller header is set by the interceptor, from the caller it verified.

The review found that nothing in this package set the header the target reads as its caller
(``REQUISITION_CALLER_HEADER``): the interceptor passed on a body only, so the header the target saw was whatever the
client sent, and one client could name another's caller. Now, on an allowed ``tools/call``, the interceptor sets
``transformedGatewayRequest.headers[<the target's caller header>]`` (``REQUISITION_TARGET_CALLER_HEADER``, default
``X-Requisition-Caller``) to its own caller key, overwriting what the client sent; a client value of that header is
never passed on.

What stays true, and is stated (not measured live): the target can trust that header only when it accepts traffic
solely from the gateway AND the gateway's interceptor sets it. The target says so at WARNING when it starts."""

import copy
import json

import pytest

from requisition_aws import interceptor as icp
from requisition_aws import mcp_target

from .test_gate_rules import env_for
from .test_interceptor import body_of, event, ic, with_id  # noqa: F401 - the ic fixture
from .test_mcp_target import make_target

FIXTURE_KEY = "sigv4:AKIAFIXTURENOTREAL01"  # the fixture's SigV4 access-key id, as the default source reads it


def approved(ic, fake, mutate=None):
    ev = copy.deepcopy(event("request_tools_call_refund.json"))
    if mutate:
        mutate(ev)
    first = ic.handle(copy.deepcopy(ev))
    fake.approve(body_of(first)["result"]["_meta"]["requisition"]["request_id"])
    return ic.handle(with_id(ev, 8))


def test_an_allowed_call_carries_the_verified_caller_in_the_targets_caller_header(ic, fake):
    out = approved(ic, fake)
    passed = out["mcp"]["transformedGatewayRequest"]
    assert passed.get("headers") == {"X-Requisition-Caller": FIXTURE_KEY}, passed.keys()
    assert passed["body"]["params"]["name"] == "refunds___payments_refund_send"  # the positive control: body built


def test_a_client_value_of_the_caller_header_is_overwritten_never_passed_on(ic, fake):
    def forge(ev):
        ev["mcp"]["gatewayRequest"]["headers"]["X-Requisition-Caller"] = "alice"

    out = approved(ic, fake, forge)
    headers = out["mcp"]["transformedGatewayRequest"].get("headers")
    assert headers == {"X-Requisition-Caller": FIXTURE_KEY}, headers


def test_the_header_name_is_configurable(fake, tmp_path):
    it = icp.from_env(env_for(fake, tmp_path, REQUISITION_TARGET_CALLER_HEADER="X-Other-Caller"))
    assert it.target_caller_header == "X-Other-Caller"
    (tmp_path / "d").mkdir()
    (tmp_path / "e").mkdir()
    assert icp.from_env(env_for(fake, tmp_path / "d")).target_caller_header == "X-Requisition-Caller"
    with pytest.raises(Exception) as error:
        icp.from_env(env_for(fake, tmp_path / "e", REQUISITION_TARGET_CALLER_HEADER="X Other"))
    assert str(error.value).startswith("REQUISITION_TARGET_CALLER_HEADER ")


def test_a_refusal_carries_no_caller_header(ic, fake):
    out = ic.handle(event("request_tools_call_refund.json"))  # pending: an isError answer, nothing passed on
    assert "transformedGatewayRequest" not in out["mcp"]


def test_the_target_warns_at_start_that_it_trusts_its_caller_header_as_is(fake, tmp_path, clock, caplog):
    with caplog.at_level("WARNING"):
        make_target(fake, tmp_path, clock, caller_header="X-Requisition-Caller")
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("x-requisition-caller" in w.lower() and "as-is" in w and "interceptor" in w for w in warnings), warnings


def test_the_docs_no_longer_call_the_targets_caller_header_verified():
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    dockerfile = (root / "deploy" / "target" / "Dockerfile").read_text()
    assert "unmeasured" in dockerfile and "solely from the gateway" in dockerfile
    readme = (root / "README.md").read_text()
    assert "solely from the gateway" in readme
    text = (root / "tests" / "test_caller_binding.py").read_text()
    assert "the target: the\ncaller header" not in text
    assert json.dumps(mcp_target.__doc__).count("solely from the gateway") >= 1
