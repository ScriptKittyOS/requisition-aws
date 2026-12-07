# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The caller credential in the server's form only, and never in a log line.

Requisition mints a caller credential as ``rqc_<16 lower-case hex>_<64 lower-case hex>_<8 lower-case hex>`` and reads
no other. A value outside that form (a trailing CR or LF from a file or a pasted secret, above all) is refused when the
``Client`` is built, when the credential is replaced (the interceptor's re-read) and when the Lambda entry reads the
caller secret: http.client refuses a header value with CR or LF with a ValueError whose text carries the value
(``Bearer <credential>``), and a log line that printed it would hold the bearer. Every refusal names the form, never
the value. The forms' catch-alls log an unexpected error by its type only (the Strands hook included)."""

import http.client
import importlib.util
import json
import logging
import pathlib

import pytest

from requisition_aws import client as client_mod
from requisition_aws.client import Client, RequisitionUnavailable
from requisition_aws.strands_hook import RequisitionHook

from .fake_requisition import synthetic_credential

ENTRY = pathlib.Path(__file__).resolve().parent.parent / "deploy" / "lambda" / "interceptor_entry.py"


well_formed = synthetic_credential  # a synthetic credential in the server's form, derived from a tag (no secret)


GOOD = well_formed("credential-form-test")


def off_form(good: str) -> list[str]:
    """GENERATED: values outside the form (each differs from a well-formed one in one way)."""
    _, public, secret, crc = good.split("_")
    out = [good + tail for tail in ("\n", "\r", "\r\n", " ", "\t", "\x00", "\x0b", "\x85", " ")]
    out += [lead + good for lead in ("\n", " ", "﻿")]
    out += [good[:i] + "\r\n" + good[i:] for i in (4, 21, 50)]
    out += ["", "rqc_", "rqc_x", "rqc_test_credential", good.upper(), "RQC" + good[3:], "rqx" + good[3:]]
    out += ["rqc_%s_%s_%s" % (public[:-1], secret, crc), "rqc_%s_%s_%s" % (public + "0", secret, crc),
            "rqc_%s_%s_%s" % (public, secret[:-1], crc), "rqc_%s_%s_%s" % (public, secret, crc + "0"),
            "rqc_%s-%s_%s" % (public, secret, crc), "rqc_%s_%s" % (public, secret)]
    # one character of each part replaced by a character that is not lower-case hex (Unicode digits included)
    for at in (4, 25, len(good) - 1):
        for ch in ("g", "A", "٠", "０", "é"):
            out.append(good[:at] + ch + good[at + 1:])
    return out


def test_the_form_is_the_servers_and_only_it():
    assert client_mod.credential_well_formed(GOOD)
    assert client_mod.credential_well_formed(well_formed("another"))
    for value in off_form(GOOD):
        assert not client_mod.credential_well_formed(value), repr(value)
    for value in (None, 1, b"x", GOOD.encode()):
        assert not client_mod.credential_well_formed(value)


@pytest.mark.parametrize("value", off_form(GOOD))
def test_a_client_is_never_built_with_a_credential_outside_the_form_and_the_refusal_never_carries_it(value):
    with pytest.raises(ValueError) as caught:
        Client("http://127.0.0.1:9", value, "rqp_" + "0" * 32, timeout=1)
    # the refusal is one fixed text: it names the form, never the value
    assert str(caught.value) in (client_mod.CREDENTIAL_REFUSED, "a caller credential is required")


def test_a_built_client_refuses_to_take_a_credential_outside_the_form():
    c = Client("http://127.0.0.1:9", GOOD, "rqp_" + "0" * 32, timeout=1)
    for value in off_form(GOOD):
        with pytest.raises(ValueError):
            c.credential = value
        assert c.credential == GOOD
    c.credential = well_formed("replaced")
    assert c.credential == well_formed("replaced")


def test_a_transport_value_error_is_unavailable_by_its_type_only(monkeypatch):
    """http.client's own refusal of a header value carries the value; the client answers by the error's type."""
    def refuse(self, *a, **kw):
        raise ValueError("Invalid header value %r" % ("Bearer " + GOOD).encode())
    monkeypatch.setattr(http.client.HTTPConnection, "request", refuse)
    c = Client("http://127.0.0.1:9", GOOD, "rqp_" + "0" * 32, timeout=1)
    with pytest.raises(RequisitionUnavailable) as caught:
        c.keys()
    assert GOOD not in str(caught.value) and "ValueError" in str(caught.value)


def test_the_strands_hook_logs_an_unexpected_error_by_its_type_only(caplog):
    hook = object.__new__(RequisitionHook)
    cancelled = {}

    def boom(event):
        raise RuntimeError("Invalid header value b'Bearer %s'" % GOOD)
    hook._before = boom
    hook._cancel = lambda event, message: cancelled.setdefault("message", message)
    with caplog.at_level(logging.DEBUG):
        hook.before_tool_call(object())
    logged = "\n".join(r.getMessage() + "\n" + (r.exc_text or "") + "\n" + repr(r.exc_info) for r in caplog.records)
    assert caplog.records, "the failure is logged"
    assert GOOD not in logged and "RuntimeError" in logged
    assert GOOD not in cancelled["message"]


def test_the_interceptor_never_takes_a_re_read_credential_outside_the_form():
    from requisition_aws.interceptor import Interceptor

    class Gate:
        client = Client("http://127.0.0.1:9", GOOD, "rqp_" + "0" * 32, timeout=1)
    for value in off_form(GOOD):
        icp = object.__new__(Interceptor)
        icp.gate, icp.credential_source, icp._last_reread = Gate, (lambda v=value: v), None
        icp.reread_interval, icp.monotonic = 0, (lambda: 0.0)
        why = icp._reread_credential()
        assert why is not None and value.strip() not in why if value.strip() else why is not None
        assert Gate.client.credential == GOOD


def test_the_lambda_entry_reads_only_a_credential_in_the_form(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("interceptor_entry_form_test", ENTRY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    principal = "rqp_" + "0" * 32
    monkeypatch.setenv("REQUISITION_SECRET_ARN", "arn:aws:secretsmanager:us-east-2:000000000000:secret:fixture")
    monkeypatch.setenv("REQUISITION_PRINCIPAL_EXPECTED", principal)
    value = {}
    monkeypatch.setattr(mod, "_secrets_client", lambda: type("S", (), {"get_secret_value": staticmethod(
        lambda SecretId: {"SecretString": json.dumps(value)})})())  # noqa: N803 - boto3's name
    value.update(credential=GOOD, principal=principal)
    assert mod._read_caller() == (GOOD, principal)
    for bad in off_form(GOOD):
        value.update(credential=bad)
        with pytest.raises(ValueError) as caught:
            mod._read_caller()
        if bad.strip():
            assert bad.strip() not in str(caught.value)
