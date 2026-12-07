# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The TLS of the client's https connections, against local TLS servers with certificates made here by the
``openssl`` command (P-384; any OpenSSL 3 makes them). The client trusts the test CA through its own named setting,
``ca_file`` (REQUISITION_CA_FILE): the environment's SSL_CERT_FILE no longer reaches it (tests/test_transport_trust.py)."""

import http.server
import ssl
import subprocess
import threading

import pytest

from requisition_aws.client import PROFILE_GROUPS, Client, RequisitionUnavailable, offered_groups, tls_context

from .fake_requisition import TEST_CREDENTIAL


def _openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    for name in ("ca", "other"):
        _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2",
                 "-subj", f"/CN={name}", "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.crt"),
                 "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    (d / "leaf.ext").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    for leaf, issuer in (("leaf", "ca"), ("otherleaf", "other")):
        _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-subj", "/CN=localhost",
                 "-keyout", str(d / f"{leaf}.key"), "-out", str(d / f"{leaf}.csr"))
        _openssl("x509", "-req", "-in", str(d / f"{leaf}.csr"), "-CA", str(d / f"{issuer}.crt"), "-CAkey",
                 str(d / f"{issuer}.key"), "-CAcreateserial", "-days", "2", "-extfile", str(d / "leaf.ext"),
                 "-out", str(d / f"{leaf}.crt"))
    return d


class _Keys(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (the stdlib's name)
        body = b"{}"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def serve(pki):
    servers = []

    def start(maximum=ssl.TLSVersion.TLSv1_3, leaf="leaf", group=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = maximum
        if group:
            context.set_ecdh_curve(group)  # the server offers this one group alone
        context.load_cert_chain(pki / f"{leaf}.crt", pki / f"{leaf}.key")
        server = http.server.HTTPServer(("127.0.0.1", 0), _Keys)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"https://localhost:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _keys(url, ca_file=None):
    return Client(base_url=url, credential=TEST_CREDENTIAL, principal="p", timeout=5, ca_file=ca_file).keys()


def test_the_context_is_tls13_only_and_verifies():
    context = tls_context()
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_a_trusted_tls13_server_is_reached(serve, pki, monkeypatch):
    ca = str(pki / "ca.crt")
    assert _keys(serve(), ca) == b"{}"


def test_tls12_is_refused(serve, pki, monkeypatch):
    ca = str(pki / "ca.crt")
    with pytest.raises(RequisitionUnavailable, match="unreachable"):
        _keys(serve(maximum=ssl.TLSVersion.TLSv1_2), ca)


def test_verification_is_not_inherited_from_the_process_default(serve, pki, monkeypatch):
    # what PYTHONHTTPSVERIFY=0 (or a caller) does to http.client's default context must not reach the client
    ca = str(pki / "ca.crt")
    monkeypatch.setattr(ssl, "_create_default_https_context", ssl._create_unverified_context)
    with pytest.raises(RequisitionUnavailable, match="unreachable"):
        _keys(serve(leaf="otherleaf"), ca)
    assert _keys(serve(), ca) == b"{}"


# The key-exchange groups: the client offers the server profile's groups
# (X25519MLKEM768, SecP384r1MLKEM1024, then secp384r1) as far as this runtime can name them, and nothing outside
# them, so a server that shares only x25519 is refused, as the monolith's clients refuse it.

def test_the_offer_is_the_profile_as_far_as_this_runtime_names_it():
    offered = offered_groups()
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        assert offered == ("secp384r1",)  # no ML-KEM in this OpenSSL: the profile's classical group alone
    elif hasattr(ssl.SSLContext, "set_groups"):
        assert offered == PROFILE_GROUPS
    else:
        assert offered is None  # OpenSSL's own list (X25519MLKEM768 first): this ssl module names no group list
    assert PROFILE_GROUPS == ("X25519MLKEM768", "SecP384r1MLKEM1024", "secp384r1")


def test_a_secp384r1_server_is_reached(serve, pki, monkeypatch):
    ca = str(pki / "ca.crt")
    assert _keys(serve(group="secp384r1"), ca) == b"{}"


def test_an_x25519_only_server_is_refused(serve, pki, monkeypatch):
    if offered_groups() is None:
        pytest.skip("OpenSSL 3.5 or later under an ssl module without SSLContext.set_groups: the client keeps "
                    "OpenSSL's own list, which offers x25519 (test_an_x25519_only_server_is_reached_on_this_runtime)")
    ca = str(pki / "ca.crt")
    with pytest.raises(RequisitionUnavailable, match="unreachable"):
        _keys(serve(group="X25519"), ca)


def test_an_x25519_only_server_is_reached_on_this_runtime(serve, pki, monkeypatch):
    # the one runtime this module cannot narrow (OpenSSL 3.5+ under an ssl module without set_groups): it offers
    # OpenSSL's own list, x25519 included, and says so in tls_context's docstring; pinned so a change shows
    if offered_groups() is not None:
        pytest.skip("this runtime narrows the offer to the profile (test_an_x25519_only_server_is_refused)")
    ca = str(pki / "ca.crt")
    assert _keys(serve(group="X25519"), ca) == b"{}"


class _GroupsContext:
    """Stands for an ssl module that has SSLContext.set_groups (none on the Python versions this repository runs):
    records what tls_context() asks of it."""

    def __init__(self):
        self.calls = []

    def __setattr__(self, name, value):
        if name != "calls":
            self.calls.append(("set", name, value))
        object.__setattr__(self, name, value)

    def set_groups(self, groups):
        self.calls.append(("set_groups", groups))

    def set_ecdh_curve(self, name):
        self.calls.append(("set_ecdh_curve", name))


def test_with_set_groups_the_context_is_given_the_profile_as_one_openssl_group_list(monkeypatch):
    # the set_groups branch of tls_context(): no Python here has SSLContext.set_groups (hasattr is False on 3.12), so
    # it runs against a stand-in context. NOT CHECKED against a CPython release that has the method.
    import requisition_aws.client as client

    fake = _GroupsContext()
    monkeypatch.setattr(client.ssl, "SSLContext", lambda protocol: fake)
    monkeypatch.setattr(client, "_load_system_store", lambda context: context.calls.append(("system store",)))
    monkeypatch.setattr(client, "offered_groups", lambda: PROFILE_GROUPS)
    assert client.tls_context() is fake
    assert fake.calls == [
        ("system store",),
        ("set", "minimum_version", ssl.TLSVersion.TLSv1_3),
        ("set_groups", "X25519MLKEM768:SecP384r1MLKEM1024:secp384r1"),
    ]
