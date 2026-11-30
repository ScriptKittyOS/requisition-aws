# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The Python counterparts of the TypeScript proxy's redirect and child-environment findings: one configured origin,
bounded answers, and a child process that gets an allow-listed environment.

What was checked: the adapters' own /v1 client (``client.py``) uses ``http.client`` (no redirect is followed, a 3xx is
a refusal) and reads at most ``MAX_ANSWER_BYTES``; neither the interceptor nor the target forwards to an upstream over
HTTP or starts an MCP child. The counterparts found:

* redirects and answer sizes: ``deploy/gateway/capture_tools_list.py`` (operator-run) sent its SigV4-signed
  ``tools/list`` with ``urllib.request.urlopen``, which follows a 301/302/303 to any origin as a GET carrying the
  request's headers (the ``Authorization`` among them), and read the answer with no bound. ``target_flow.McpHttpClient``
  (the demo's MCP client) read its answer with no bound.
* the child's environment: ``demo_flow.verify_all`` starts ``bin/verify_offline.py``, which starts the operator-named
  ``--lab-verify`` program, and ``demo_flow.airgap_check`` starts docker (through the operator's load wrapper): each
  inherited the whole environment, ``REQUISITION_CRED`` (the demo's caller credential) and the AWS keys included.

Now: redirects are refused, answers are read up to ``client.MAX_ANSWER_BYTES`` (1 MiB) and refused beyond, and a
child gets ``PATH``, ``HOME``, ``LANG``, ``LC_ALL``, ``TZ``, ``TMPDIR`` plus the names the operator lists in
``REQUISITION_CHILD_ENV`` (comma-separated); ``REQUISITION_CRED`` is never passed on, even when listed."""

import http.server
import importlib.util
import json
import pathlib
import subprocess
import threading

import pytest

from requisition_aws import demo_flow, settings
from requisition_aws.client import MAX_ANSWER_BYTES
from requisition_aws.demo_flow import Transcript, airgap_check, verify_all

ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET = "rqc_child-must-not-see-this"


def load_capture():
    spec = importlib.util.spec_from_file_location("capture_tools_list_under_test",
                                                  ROOT / "deploy" / "gateway" / "capture_tools_list.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Server:
    """A loopback HTTP server: ``answer(handler)`` decides each POST/GET; every request is recorded."""

    def __init__(self, answer):
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                length = int(self.headers.get("content-length") or 0)
                seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                             "body": self.rfile.read(length) if length else b""})
                answer(self)

            do_GET = do_POST = _any

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def reply(status, body=b"", headers=None):
    def answer(h):
        h.send_response(status)
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.send_header("content-length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
    return answer


# --- redirects and bounds: the capture script and the demo's MCP client ------------------------------------------------


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_capture_script_never_follows_a_redirect(status):
    capture = load_capture()
    other = Server(reply(200, b'{"result": {"tools": []}}'))
    first = Server(reply(status, headers={"location": other.url + "/elsewhere"}))
    try:
        with pytest.raises(Exception):
            capture.post_once(first.url + "/mcp", b'{"jsonrpc": "2.0"}', {"Authorization": "AWS4-HMAC-SHA256 x",
                                                                          "Content-Type": "application/json"})
        assert other.seen == [], f"the redirect target was called: {other.seen}"
        assert len(first.seen) == 1
    finally:
        first.close()
        other.close()


def test_the_capture_script_reads_at_most_the_bound():
    capture = load_capture()
    big = Server(reply(200, b"{" + b" " * MAX_ANSWER_BYTES + b"}"))
    ok = Server(reply(200, b'{"result": {"tools": []}}'))
    try:
        with pytest.raises(Exception):
            capture.post_once(big.url + "/mcp", b"{}", {"Content-Type": "application/json"})
        # the positive control: an ordinary answer is returned
        assert json.loads(capture.post_once(ok.url + "/mcp", b"{}", {"Content-Type": "application/json"})) == \
            {"result": {"tools": []}}
    finally:
        big.close()
        ok.close()


def test_the_demo_mcp_client_reads_at_most_the_bound():
    from requisition_aws.target_flow import McpHttpClient

    big = Server(reply(200, b"{" + b" " * MAX_ANSWER_BYTES + b"}", {"content-type": "application/json"}))
    ok = Server(reply(200, b'{"jsonrpc": "2.0", "id": 1, "result": {}}', {"content-type": "application/json"}))
    try:
        host, port = big.httpd.server_address
        with pytest.raises(Exception):
            McpHttpClient(host, port).request("tools/list")
        host, port = ok.httpd.server_address
        assert McpHttpClient(host, port).request("tools/list")[0] == 200
    finally:
        big.close()
        ok.close()


# --- the environment of the demo's child processes ------------------------------------------------------------------


def record():
    return {"kind": "statement", "act_type": "payments.refund_send", "arguments": {"a": 1},
            "record": {"signed_payload": "{}", "receipt_hash": "x", "signature": "x", "key_id": "k"}}


def capture_run(calls):
    def run(cmd, **kw):
        calls.append(kw)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return run


def test_the_offline_check_child_gets_an_allow_listed_environment(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(demo_flow.subprocess, "run", capture_run(calls))
    for name, value in {"REQUISITION_CRED": SECRET, "AWS_SECRET_ACCESS_KEY": "aws-secret", "PATH": "/usr/bin",
                        "HOME": str(tmp_path), "LANG": "C.UTF-8", "OTHER_THING": "x"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("REQUISITION_CHILD_ENV", raising=False)
    verify_all([record()], str(tmp_path / "out"), lab_verify="lab-verify", registry_path="keys.json", t=Transcript())
    [kw] = calls
    env = kw.get("env")
    assert env is not None, "the child inherited the whole environment"
    assert SECRET not in json.dumps(env) and "aws-secret" not in json.dumps(env) and "OTHER_THING" not in env
    assert env["PATH"] == "/usr/bin" and env["HOME"] == str(tmp_path) and env["LANG"] == "C.UTF-8"


def test_the_operator_lists_extra_names_and_the_credential_is_never_one(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(demo_flow.subprocess, "run", capture_run(calls))
    monkeypatch.setenv("REQUISITION_CRED", SECRET)
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("REQUISITION_CHILD_ENV", "XDG_RUNTIME_DIR")
    verify_all([record()], str(tmp_path / "out"), lab_verify="lab-verify", registry_path="keys.json", t=Transcript())
    assert calls[0]["env"]["XDG_RUNTIME_DIR"] == "/run/user/1000"
    for listed in ("REQUISITION_CRED", "XDG_RUNTIME_DIR,REQUISITION_CRED", " XDG_RUNTIME_DIR", "xdg runtime", ""):
        monkeypatch.setenv("REQUISITION_CHILD_ENV", listed)
        with pytest.raises(settings.SettingError) as error:
            verify_all([record()], str(tmp_path / "out2"), lab_verify="lab-verify", registry_path="keys.json",
                       t=Transcript())
        assert str(error.value).startswith("REQUISITION_CHILD_ENV "), listed


def test_the_airgap_child_gets_an_allow_listed_environment(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setenv("REQUISITION_CRED", SECRET)
    monkeypatch.delenv("REQUISITION_CHILD_ENV", raising=False)
    keys = tmp_path / "k.json"
    keys.write_text("{}")
    airgap_check([{"kind": "statement", "act_type": "payments.refund_send"}], str(tmp_path), registry_path=str(keys),
                 req_tree=str(tmp_path), t=Transcript(), run=capture_run(calls))
    [kw] = calls
    assert kw.get("env") is not None and SECRET not in json.dumps(kw["env"])
