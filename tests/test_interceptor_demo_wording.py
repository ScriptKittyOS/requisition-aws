# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The local interceptor demo says what the interceptor does now.

The review found ``demo/run_interceptor_local.py`` printing ``caller source: legacy_session`` when none was set (the
default is ``sigv4`` since 0.2.1), and summarising an allowed ``tools/call`` as "PASSED THROUGH UNCHANGED" (the call
passed on is now built from the approved record, with the target's caller header)."""

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def demo():
    spec = importlib.util.spec_from_file_location("run_interceptor_local_wording", ROOT / "demo" / "run_interceptor_local.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_demo_prints_the_default_caller_source_the_interceptor_uses():
    from requisition_aws import interceptor as icp

    mod = demo()
    assert mod.caller_source_shown({}) == icp.DEFAULT_CALLER_SOURCE == "sigv4"
    assert mod.caller_source_shown({"REQUISITION_CALLER_SOURCE": "jwt"}) == "jwt"


def test_an_allowed_call_is_summarised_as_built_not_unchanged():
    mod = demo()
    out = {"mcp": {"transformedGatewayRequest": {"headers": {"X-Requisition-Caller": "sigv4:AKIAPLACEHOLDERLOCAL"},
                                                 "body": {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                          "params": {"name": "t", "arguments": {}}}}}}
    text = mod.summarize(out)
    assert "UNCHANGED" not in text and "approved record" in text
    listing = {"mcp": {"transformedGatewayRequest": {"body": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}}}}
    assert "needs no approval" in mod.summarize(listing)  # the positive control: unchanged for a listing
