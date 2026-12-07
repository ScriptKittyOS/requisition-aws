# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Who the client trusts, and where plain http may go.

* Trust comes only from the connector's own named setting (``ca_file``, ``REQUISITION_CA_FILE``), or else from the
  system store at the paths this Python's OpenSSL was built with. ``SSL_CERT_FILE`` and ``SSL_CERT_DIR`` (which
  OpenSSL's default paths read, even under ``python3 -I``) change nothing.
* The plain http rule is ONE explicit list, the same bytes as requisition-ts's
  (tests/vectors/plaintext_hosts_vectors.v1.json): loopback always; with the private opt-in RFC 1918, 169.254/16,
  fc00::/7 and fe80::/10 IP literals; nothing else (no NAT64, no IPv4-mapped, no reserved or documentation range).
"""

import http.server
import json
import pathlib
import shutil
import ssl
import subprocess
import threading

import pytest

from requisition_aws import interceptor as icp
from requisition_aws import settings
from requisition_aws.client import Client, RequisitionUnavailable, plaintext_allowed, tls_context

from .fake_requisition import TEST_CREDENTIAL
from .test_setting_values import BUILDERS

VECTORS = pathlib.Path(__file__).parent / "vectors" / "plaintext_hosts_vectors.v1.json"


def _openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, text=True).stdout


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("trust")
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2",
             "-subj", "/CN=trust test CA", "-keyout", str(d / "ca.key"), "-out", str(d / "ca.crt"),
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    (d / "leaf.ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-subj", "/CN=localhost",
             "-keyout", str(d / "leaf.key"), "-out", str(d / "leaf.csr"))
    _openssl("x509", "-req", "-in", str(d / "leaf.csr"), "-CA", str(d / "ca.crt"), "-CAkey", str(d / "ca.key"),
             "-CAcreateserial", "-days", "2", "-extfile", str(d / "leaf.ext"), "-out", str(d / "leaf.crt"))
    # a second CA that signs a certificate for the same name (the named file does not name it)
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2",
             "-subj", "/CN=other CA", "-keyout", str(d / "other-ca.key"), "-out", str(d / "other-ca.crt"),
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    _openssl("x509", "-req", "-in", str(d / "leaf.csr"), "-CA", str(d / "other-ca.crt"), "-CAkey", str(d / "other-ca.key"),
             "-CAcreateserial", "-days", "2", "-extfile", str(d / "leaf.ext"), "-out", str(d / "other-leaf.crt"))
    # an OpenSSL hashed directory holding the CA, as SSL_CERT_DIR names one
    (d / "certdir").mkdir()
    name = _openssl("x509", "-hash", "-noout", "-in", str(d / "ca.crt")).strip() + ".0"
    shutil.copy(d / "ca.crt", d / "certdir" / name)
    return d


class _Keys(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (the stdlib's name)
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


def _serve(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    server = http.server.HTTPServer(("127.0.0.1", 0), _Keys)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def url(pki):
    server = _serve(pki / "leaf.crt", pki / "leaf.key")
    yield f"https://localhost:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def other_url(pki):
    server = _serve(pki / "other-leaf.crt", pki / "leaf.key")
    yield f"https://localhost:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _keys(url, **kw):
    return Client(base_url=url, credential=TEST_CREDENTIAL, principal="p", timeout=5, **kw).keys()


def test_ssl_cert_file_does_not_change_whom_the_client_trusts(url, pki, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(pki / "ca.crt"))
    with pytest.raises(RequisitionUnavailable, match="unreachable"):
        _keys(url)


def test_ssl_cert_dir_does_not_change_whom_the_client_trusts(url, pki, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", "/nonexistent")
    monkeypatch.setenv("SSL_CERT_DIR", str(pki / "certdir"))
    with pytest.raises(RequisitionUnavailable, match="unreachable"):
        _keys(url)


def test_the_named_setting_is_the_trust_anchor(url, pki):
    assert _keys(url, ca_file=str(pki / "ca.crt")) == b"{}"
    context = tls_context(str(pki / "ca.crt"))
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True


def test_a_named_ca_file_that_cannot_be_read_refuses_to_build(pki):
    for bad in ("", str(pki / "missing.crt"), str(pki)):
        with pytest.raises(ValueError, match="ca_file"):
            Client(base_url="https://localhost:1", credential=TEST_CREDENTIAL, principal="p", ca_file=bad)


def test_requisition_ca_file_is_a_known_setting_the_entries_read(pki):
    assert "REQUISITION_CA_FILE" in settings.KNOWN_SETTINGS
    assert "REQUISITION_CA_FILE" in (icp.from_env.__doc__ or "")


@pytest.mark.parametrize("entry", sorted(BUILDERS))
def test_each_entry_point_hands_requisition_ca_file_to_its_client(fake, tmp_path, pki, url, other_url, entry):
    """interceptor.from_env and mcp_target.from_env, built with REQUISITION_CA_FILE naming the test CA: the client reaches
    a server whose certificate that CA signed, and refuses one whose certificate another CA signed."""
    env_of, build = BUILDERS[entry]

    def client(base_url):
        built = build(env_of(fake, tmp_path, REQUISITION_URL=base_url, REQUISITION_CA_FILE=str(pki / "ca.crt")))
        return (built[0] if isinstance(built, tuple) else built).gate.client

    assert client(url).keys() == b"{}"
    with pytest.raises(RequisitionUnavailable, match="unreachable"):
        client(other_url).keys()


@pytest.mark.parametrize("case", json.loads(VECTORS.read_text())["cases"], ids=lambda c: c["host"])
def test_the_plaintext_rule_is_the_shared_list(case):
    assert plaintext_allowed(case["host"], False) is case["plain"]
    assert plaintext_allowed(case["host"], True) is case["private"]
