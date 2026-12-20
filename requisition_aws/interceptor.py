# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""An AWS Lambda handler for an AgentCore Gateway REQUEST interceptor (MCP targets), gating every
``tools/call`` on Requisition's signed allow for its exact arguments.

AWS's documented contract (fetched 2026-11-09, read-only; tested against fixtures built from it,
never against a live Gateway):

* input (gateway-interceptors-types.html, "Request interceptor input payload"):
  ``{"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": "<raw>"},
  "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": {...}, "body": {jsonrpc}}}}``;
  ``headers`` only when ``passRequestHeaders`` is true (gateway-interceptors-configuration.html:
  default false). A RESPONSE invocation adds ``gatewayResponse``.
* output: ``{"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": ...}}}``
  to pass the request on, or ``{"mcp": {"transformedGatewayResponse": {"statusCode", "body"}}}``, which
  the Gateway answers immediately ("even if transformedGatewayRequest is also provided").
* tool names are ``${target_name}___${tool_name}`` (gateway-tool-naming.html).
* "The gateway may retry requests to interceptor Lambda functions in case of failures or timeouts"
  (gateway-interceptors.html, security best practices 3): every Requisition call here is idempotent
  through the store.

Behaviour:

* deny by default, and every message passed on outside an approved call BUILT here from its parsed form, never the
  request as sent (requisition-ts's proxy builds them so: builtRequest): a message with an ``id`` is a request
  whatever its method name; ``initialize`` (this function's own ``clientInfo``, no capabilities, a protocol version
  from ``INITIALIZE_VERSIONS``: the one asked for when listed, else the newest), ``ping`` (no params), ``tools/list``
  (a ``cursor`` that is a string of at most ``MAX_CURSOR_BYTES`` UTF-8 bytes) and ``server/discover`` pass, with the
  protocol version ``_meta`` member set from the declared header (as on an allow), nothing else of the caller's; any
  other request (``notifications/tools/call`` included) is JSON-RPC -32601; an id that is not a string or an
  integer is -32600. A message without an ``id`` is a notification: ``notifications/initialized`` (no params) passes;
  every other one is dropped, answered 202 with no body, nothing proposed: a ``tools/call`` without an id, and
  ``notifications/cancelled`` (this function holds no call in flight, so no cancellation names one of the caller's
  own; requisition-ts's proxy passes a cancellation only for a call the client has in flight through it).
* a header that contradicts the body (``Mcp-Method``; ``Mcp-Name`` after the ``=?base64?…?=``
  sentinel is decoded) is 400 ``-32020`` HeaderMismatch (transports/streamable-http#server-validation).
* ``tools/call`` of an unregistered tool: a ``CallToolResult`` with ``isError: true`` (denied).
* a registered tool marked drifted at listing (below): ``isError`` naming ``catalog_drift`` or
  ``catalog_unencodable``; nothing is proposed.
* a gated ``tools/call`` carrying MRTR ``inputResponses`` or ``requestState`` (2026-07-28): refused
  ``mrtr_input_unsigned`` (the act hashes only ``arguments``; that input would reach the tool unsigned).
* registered: dedupe/propose; not yet sanctioned: ``isError: true`` "awaiting approval <request id>";
  refused: ``isError: true``; sanctioned: execute (the stored body replayed on a retry); a signed
  ``deny``: ``isError: true`` naming the code.
* what passes on an allow is BUILT from the approved record, never the request as sent:
  ``{"jsonrpc": "2.0", "id", "method": "tools/call", "params": {"name": <the registered tool>, "arguments": <the
  approved arguments>}}``, plus ``params._meta`` holding ``progressToken`` alone when the call sent one as a token
  (a string of at most 256 UTF-8 bytes, or a safe integer, not a boolean; ``progress_token_ok``; otherwise dropped)
  (``FORWARDED_META``), and ``params._meta["io.modelcontextprotocol/protocolVersion"]`` set HERE from the version the
  request's ``MCP-Protocol-Version`` header declares, when that version's requests carry it in ``_meta``
  (``META_VERSIONS``: 2026-07-28); never copied from the caller's ``_meta``. No declared version: nothing set. Every
  other member (other ``_meta`` keys, every other ``io.modelcontextprotocol/*`` key, ``task``, any extra ``params``
  or top-level member) is dropped: no signed hash covers it.
* the target's caller header: what passes on an allow also carries
  ``transformedGatewayRequest.headers[<REQUISITION_TARGET_CALLER_HEADER>]`` (default ``X-Requisition-Caller``) set to
  THIS function's caller key (the one it verified, or the session text under the acknowledged ``legacy_session``),
  overwriting whatever the client sent; a client value of that header is never passed on. The target behind the
  Gateway reads its caller from that header (mcp_target.py). It can trust it only when it accepts traffic solely from
  the gateway and the gateway's interceptor sets it; neither is measured live (nor whether the Gateway applies the
  interceptor's headers over the client's for the target).
* a ``tools/call`` whose ``_meta`` protocolVersion is not the version its ``MCP-Protocol-Version`` header declares
  (or that has no such header), or whose header comes twice: 400 ``-32020`` HeaderMismatch, nothing proposed (fail
  closed: never "pick one").
* a signed ``allow`` passes ONLY IF: its signature (and, by default,
  its ML-DSA-87 co-signature) was checked here against the pinned key file, it is before its signed
  ``exec_not_after`` (checked on EVERY allow, replayed or not), this instance's store holds the allow's
  first release, and this statement has not passed through before.
  **The first release.** Requisition answers an exact execute retry with the stored allow and no spend
  check; it says which answer is the first with the answer's ``replayed`` member (``false`` once, then
  ``true``) and ``release_id``. Only an answer that says ``replayed: false`` (a boolean; with the
  ``release_id`` the signed decision names) puts the release in the store, and an allow passes only when the
  store holds it (gate.py). A second Lambda environment that receives the same call in the same second gets the
  stored allow as ``replayed: true``; its store never held the release, so it answers ``isError``
  ``allow_already_released`` and passes nothing. An allow that does not state its release is refused
  ``release_unstated``.
  **At most one pass-through per statement, always**: a durable "passed" mark is
  written to the store (a conditional write) BEFORE the pass-through is returned; any later
  invocation that resolves to the same statement (a client reusing its JSON-RPC id, a Gateway
  retry, anything) is ``isError`` "this approval was already used; a new call needs a new approval".
* malformed input, Requisition unreachable or any internal error: a JSON-RPC ``error`` with code
  ``FAIL_CLOSED`` (-31000, outside the JSON-RPC reserved range -32768..-32000, as MCP 2026-07-28
  basic/#error-codes asks of new codes). The JSON-RPC ``id`` is echoed.

THE CALLER (caller.py): the source is configuration,
``REQUISITION_CALLER_SOURCE``, and an approval is spent only by the caller who asked for it:

* ``sigv4`` (the DEFAULT) / ``jwt``: the caller key is the SigV4 access-key id of the forwarded ``Authorization``
  (or a JWKS-verified JWT's ``iss|sub``); the signed ``session`` is ``caller_session(caller key,
  client id)`` (the client's own id: ``Mcp-Session-Id`` on a legacy request,
  ``params._meta["requisition/session"]`` on a 2026-07-28 one, whose ``Mcp-Session-Id`` is ignored);
  the call key is ``sha256(gateway id | caller key | JSON-RPC id | act_hash)``. A rotated credential
  between the pending call and the re-call is a new act: pending again (availability, never a
  second run).
* ``legacy_session`` (the earlier behaviour; unverified): the raw ``Mcp-Session-Id`` is the arguments object's
  ``session`` and part of the call key ``sha256(gateway id | Mcp-Session-Id | JSON-RPC id | act_hash)``. Any caller
  can send any session text, so a second caller sending the first caller's text spends the first caller's approval.
  It starts only with ``REQUISITION_ALLOW_LEGACY_SESSION_CALLER`` exactly ``1`` and then warns (``UNVERIFIED
  CALLER``) at every start; otherwise ``from_env`` refuses to start.
* no caller key (no header, passRequestHeaders false, an unverifiable token): ``FAIL_CLOSED`` with
  ``data.code = "caller_identity_absent"``. Every ``tools/call`` logs the request's header NAMES
  (never a value), so one live call measures what arrives.

The gateway id comes from the Lambda's configured environment (``REQUISITION_GATEWAY_ID``, set at
deploy), not ``GATEWAY_ARN`` (documented for HTTP targets only).

TOOL DEFINITIONS (catalog.py): a v2 act type pins the approved tool digests. At REQUEST the
arguments carry this form's pin. At RESPONSE on ``tools/list`` (an interception point the deployed
gateway does not have yet: deploy/gateway/g12-change-set.sh adds it), a registered tool whose
listed definition does not hash to its pin is withheld and MARKED in the store (gateway id, tool
name and pin: ``catalog.mark_key``, so a re-pin is not blocked; a mark from before the pin was in the
key still refuses); a later call to a marked tool, by name or from a cached listing, is refused, and a
marked tool is withheld from every listing, even one whose definition matches again. A listing the
check cannot read (``tools`` not a list, an entry not an object) is ``FAIL_CLOSED``
``catalog_unreadable``. A registered tool absent from one listing is not marked (tools/list pages).
Only the operator clears a mark (``python -m requisition_aws.catalog --clear-mark <gateway-id> <tool>``);
clearing approves nothing: the tool waits ``catalog_recheck_pending`` (a call is refused)
until the next listing re-checks it (still drifted: re-marked; the registered definition: served).
Marks are per Lambda environment until the store is durable.

Configuration refuses to start (every call then fails closed) without ``REQUISITION_KEYS_FILE``, or
with a plain-http ``REQUISITION_URL`` to anything but loopback (a private IP literal only with
``REQUISITION_ALLOW_PLAINTEXT_PRIVATE=1``). ``REQUISITION_REQUIRE_PQ`` defaults to on.

LIMITS (stated, not hidden):

* A Gateway retry after a timed-out FIRST pass-through is refused (fail closed): the approval may be
  lost and the agent must file again. Only the target form binds spend to effect.
* A statement spent here stays spent even if AgentCore Policy then denies or the target fails.
* An environment that receives the first release and stops before it passes the call through takes the approval
  with it: every other environment is answered ``replayed: true`` and refuses (``allow_already_released``). The
  environment that asked first refuses its own retry the same way when the first answer never arrived, arrived
  altered or was refused before its release could be recorded, or when its store was lost since (a new
  environment). A failure of a local step after that (the key file read, the position memory write) does not: the
  release is recorded first and the retry passes. Otherwise the agent must file again (a new approval).
* The local file store is per execution environment, and ``from_env`` refuses to start on it unless
  ``REQUISITION_ALLOW_SINGLE_INSTANCE_STORE`` is exactly ``1`` (store.py ``from_env``; no shared conditional-write
  store is built here). With the opt-in on a Lambda with several environments, one approval still passes at most
  once (the release rule above), but the "passed" mark is per Lambda environment. The same holds for the position memory and
  approval-keyed spend (fence.py): the deployed Lambda makes NO rollback claim (its /tmp store does
  not survive a new environment) until its store is durable; the claim holds for a local run whose
  store survives.
* The position memory: every signed record read enters the store's position memory (a different record
  at a held position: ``authority_equivocated``, both kept as evidence), and the pass-through claim
  covers the statement and the signed ``approval_request_id`` it names (a re-minted statement for an
  approval already passed through: ``approval_already_used``).
* Anyone with ``UpdateGateway`` can remove the interceptor, and then calls leave no record.
* What passes on an allow carries, in ``_meta``, ``progressToken`` and the protocol version the header declared;
  the other ``io.modelcontextprotocol/*`` keys (``clientInfo``, ``clientCapabilities``) and ``requisition/session``
  do not reach the target. Whether the Gateway forwards the transformed ``_meta`` unchanged to the target is not
  measured; our own target needs only the protocol version.
* Of the notifications only ``notifications/initialized`` passes, built here; whether
  the Gateway answers its client 202 for a dropped one as this function's answer says is not measured.
* The caller key under ``sigv4`` is what the Gateway authenticated, not anything this function can
  check: any principal in the account holding ``lambda:InvokeFunction`` on this function can invoke
  it directly with a forged header. The change set adds a Lambda permission scoped to the Gateway
  (``SourceArn``), but a Lambda permission only ADDS an allow: in one account, a principal whose
  identity policy allows invoke is not stopped by it. Gateway-only invoke also needs every other
  invoke grant removed, or an SCP or permissions boundary that denies it.
* An access-key id names a credential, not a principal: one principal holding two keys is two
  callers (fail closed), and temporary keys rotate.
* Under ``legacy_session`` (acknowledged) the session is the Gateway's (or a 2026-07-28 client's own) text, not an
  identity: the earlier limit. Two callers sending the same text are one caller.
"""

from __future__ import annotations

import base64
import binascii
import copy
import json
import logging
import os
import re
import time
from typing import Any, Callable

from . import canonical, catalog, fence, settings
from .caller import (CALLER_HEADER_FORM, LEGACY_SESSION_ACK, UNVERIFIED_CALLER_NOTICE, JwtCaller, LegacySessionCaller,
                     SigV4Caller, caller_session, header, header_values)
from .client import (Client, RequisitionError, RequisitionRefused, RequisitionUnavailable, credential_well_formed, loads_strict,
                     loads_tool_call)
from .gate import Gate, StaleExecute, ToolMismatch, arguments_object
from .keys import KeyRegistry
from .registry import ToolRegistry
from .store import from_env as store_from_env
from .store import idempotency_key

log = logging.getLogger(__name__)
# The Lambda Python runtime leaves the root logger at WARNING unless an application log level is
# configured (awslambdaric bootstrap.py:455-477). This module's own INFO level
# lets the header-names line (the live measurement of which headers arrive) reach the runtime's root handler.
log.setLevel(logging.INFO)

VERSION = "1.0"
# deny by default: each justified from the spec (MCP 2025-11-25 lifecycle for initialize/ping/
# notifications; 2026-07-28 changelog 3 for server/discover); none reaches a tool's effect. Each request passed on is
# built here (built_request), never the caller's message.
PASS_METHODS = ("initialize", "ping", "tools/list", "server/discover")
# the notifications (a message without an id) passed on, each built here (built_notification); every other is dropped
PASS_NOTIFICATIONS = ("notifications/initialized",)
INITIALIZE_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")  # newest first: the one sent when another is asked
CLIENT_INFO = {"name": "requisition-aws-interceptor", "version": "0.0.0"}
MAX_CURSOR_BYTES = 1024  # the longest tools/list cursor passed on, in UTF-8 bytes (requisition-ts's MAX_CURSOR_BYTES)
SESSION_HEADER = "mcp-session-id"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
CLIENT_SESSION_META = "requisition/session"
CLIENT_SESSION_FORM = re.compile(r"\A[A-Za-z0-9._:-]{1,64}\Z")
MRTR_MEMBERS = ("inputResponses", "requestState")
FORWARDED_META = ("progressToken",)  # the only caller _meta keys an allowed tools/call carries on
MAX_PROGRESS_TOKEN_BYTES = 256  # a string token's bound in UTF-8 bytes (the TypeScript proxy's)


def progress_token_ok(value: Any) -> bool:
    """A progress token as MCP defines it, bounded: a string of at most 256 UTF-8 bytes, or an integer (not a boolean)
    in the JSON safe-integer range. Anything else is dropped, never passed on."""
    if isinstance(value, str):
        try:
            return len(value.encode("utf-8")) <= MAX_PROGRESS_TOKEN_BYTES
        except UnicodeEncodeError:
            return False
    return isinstance(value, int) and not isinstance(value, bool) and -canonical.MAX_INTEGER <= value <= canonical.MAX_INTEGER
# protocol versions whose requests carry ``_meta[META_VERSION]`` (2026-07-28 basic/versioning); the interceptor sets it
# from the declared header for these, never from the caller's _meta
META_VERSIONS = ("2026-07-28",)
VERSION_HEADER = "mcp-protocol-version"
CALLER_SOURCES = ("legacy_session", "sigv4", "jwt")
DEFAULT_TARGET_CALLER_HEADER = "X-Requisition-Caller"  # the header the target reads its caller from (mcp_target.py)
DEFAULT_CALLER_SOURCE = "sigv4"  # verified by the Gateway (AWS_IAM inbound); legacy_session only acknowledged

# JSON-RPC 2.0 error codes (jsonrpc.org/specification 5.1), MCP's HeaderMismatch, and our refusal code
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
HEADER_MISMATCH = -32020
FAIL_CLOSED = -31000  # outside -32768..-32000 (MCP 2026-07-28 basic/#error-codes)
UNAVAILABLE = FAIL_CLOSED  # the old name, kept for the code paths that used it


def rpc_id_ok(value: Any) -> bool:
    """A JSON-RPC id this function reads: a string, or an integer (not a boolean) in the JSON safe-integer range."""
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool)
                                      and -canonical.MAX_INTEGER <= value <= canonical.MAX_INTEGER)


def _bounded_text(value: Any, limit: int) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeEncodeError:
        return False


def built_request(body: dict, declared_version: str | None) -> dict:
    """A request of ``PASS_METHODS`` as passed on, built from its parsed form: the caller's id and method, and of its
    params only what the method needs (no extra member, no caller ``_meta``): ``initialize`` this function's own client
    info, no capabilities and a version from ``INITIALIZE_VERSIONS``; ``ping`` nothing; ``tools/list`` a bounded string
    cursor; ``server/discover`` nothing; the protocol version ``_meta`` member from the declared header when it is one
    of ``META_VERSIONS``."""
    method = body["method"]
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    out: dict = {"jsonrpc": "2.0", "id": body["id"], "method": method}
    own_meta = {META_VERSION: declared_version} if declared_version in META_VERSIONS else {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        out["params"] = {"protocolVersion": asked if isinstance(asked, str) and asked in INITIALIZE_VERSIONS
                         else INITIALIZE_VERSIONS[0], "capabilities": {}, "clientInfo": dict(CLIENT_INFO)}
    elif method in ("tools/list", "server/discover"):
        built: dict = {"_meta": own_meta} if own_meta else {}
        if method == "tools/list" and _bounded_text(params.get("cursor"), MAX_CURSOR_BYTES):
            built["cursor"] = params["cursor"]
        if built:
            out["params"] = built
    return out


def built_notification(body: dict) -> dict | None:
    """A notification of ``PASS_NOTIFICATIONS`` as passed on, built from its parsed form, or None (dropped):
    ``notifications/initialized`` with no params. A ``notifications/cancelled`` is dropped whatever ``requestId`` it
    names: one invocation is one message, so this function holds no call in flight that a cancellation could name
    (requisition-ts's proxy, which holds them, passes a cancellation only for a call the client has in flight through
    it, under its own upstream id), and a cancellation passed on would name a request of the caller's choosing."""
    if body["method"] == "notifications/initialized":
        return {"jsonrpc": "2.0", "method": "notifications/initialized"}
    return None


def _out_request(body: Any, headers: dict | None = None) -> dict:
    out: dict = {"body": body}
    if headers:
        out = {"headers": headers, "body": body}
    return {"interceptorOutputVersion": VERSION, "mcp": {"transformedGatewayRequest": out}}


def approved_call(rpc_id: Any, tool_name: str, approved_args: dict, params: dict,
                  declared_version: str | None = None) -> dict:
    """The ``tools/call`` an allow passes on, built from the approved record: the registered tool's name, a
    copy of the approved arguments, and ``_meta`` holding only ``FORWARDED_META`` keys the call sent plus the protocol
    version the request's header declared (``declared_version``, when it is one of ``META_VERSIONS``)."""
    out_params: dict = {"name": tool_name, "arguments": copy.deepcopy(approved_args)}
    meta = params.get("_meta")
    kept = ({k: meta[k] for k in FORWARDED_META if k in meta and progress_token_ok(meta[k])}
            if isinstance(meta, dict) else {})
    if declared_version in META_VERSIONS:
        kept[META_VERSION] = declared_version
    if kept:
        out_params["_meta"] = kept
    return {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": out_params}


def _out_response(body: dict, status: int = 200) -> dict:
    return {"interceptorOutputVersion": VERSION, "mcp": {"transformedGatewayResponse": {"statusCode": status, "body": body}}}


def rpc_error(rpc_id: Any, code: int, message: str, data: Any = None, status: int = 200) -> dict:
    error: dict = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return _out_response({"jsonrpc": "2.0", "id": rpc_id, "error": error}, status)


def tool_error(rpc_id: Any, text: str, meta: dict | None = None) -> dict:
    result: dict = {"content": [{"type": "text", "text": text}], "isError": True}
    if meta:
        result["_meta"] = {"requisition": meta}
    return _out_response({"jsonrpc": "2.0", "id": rpc_id, "result": result})


USED = "Requisition: this approval was already used; a new call needs a new approval"
CREDENTIAL_EXPIRED = "caller_credential_expired"


class _CredentialExpired(Exception):
    """Raised out of the first attempt only: Requisition refused the cached credential as expired."""


def _decode_header_value(value: str) -> str | None:
    """The =?base64?...?= sentinel (transports/streamable-http#value-encoding), else the value."""
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    return value


class Interceptor:
    def __init__(self, gate: Gate, registry: ToolRegistry, *, gateway_id: str, agent_name: str,
                 caller: LegacySessionCaller | SigV4Caller | JwtCaller | None = None,
                 credential_source: Callable[[], str] | None = None, reread_interval: float = 60.0,
                 monotonic: Callable[[], float] = time.monotonic,
                 target_caller_header: str = DEFAULT_TARGET_CALLER_HEADER):
        """``credential_source``: reads the caller credential FRESH from where it is kept (the deployed
        entry: Secrets Manager, its cache bypassed). On ``caller_credential_expired`` the invocation re-reads
        it once and retries once; at most one re-read per ``reread_interval`` seconds per environment."""
        if not gateway_id:
            raise ValueError("gateway_id is required (REQUISITION_GATEWAY_ID)")
        if getattr(gate, "adopt_open_requests", False) is not False:
            raise ValueError("this form refuses a gate with adopt_open_requests on: the server's act-hash lookup answers "
                             "open requests filed by any form or caller on the principal")
        if gate.keys is None:
            raise ValueError("a pinned key file is required (REQUISITION_KEYS_FILE): an allow whose signature "
                             "was not checked here is never passed through")
        for name in registry.names():
            binding = registry.get(name)
            if binding.pinned_digests and binding.pin is None:
                raise ValueError(f"tool {name!r}: its act type pins several tool digests; name the one this "
                                 "gateway sends (REQUISITION_TOOLS {\"act_type\", \"tool_digest\"})")
        if not (isinstance(target_caller_header, str) and settings.TOKEN_FORM.match(target_caller_header)):
            raise ValueError("target_caller_header must be an HTTP header name")
        self.target_caller_header = target_caller_header
        self.gate = gate
        self.registry = registry
        self.gateway_id = gateway_id
        self.agent_name = agent_name
        self.caller = caller if caller is not None else SigV4Caller()  # a verified source by default
        if not (isinstance(reread_interval, (int, float)) and reread_interval > 0):
            raise ValueError("reread_interval must be a positive number of seconds")
        self.credential_source = credential_source
        self.reread_interval = float(reread_interval)
        self.monotonic = monotonic
        self._last_reread: float | None = None

    def handle(self, event: Any) -> dict:
        rpc_id = None
        try:
            if isinstance(event, dict) and "http" in event and "mcp" not in event:
                return self._http_target()
            if not isinstance(event, dict) or event.get("interceptorInputVersion") != VERSION:
                return rpc_error(None, INVALID_REQUEST, "unsupported interceptor input")
            mcp = event.get("mcp")
            if not isinstance(mcp, dict):
                return rpc_error(None, INVALID_REQUEST, "no mcp payload")
            if mcp.get("gatewayResponse") is not None:
                return self._response(mcp)
            request = mcp.get("gatewayRequest")
            body = request.get("body") if isinstance(request, dict) else None
            if not isinstance(body, dict):
                return rpc_error(None, INVALID_REQUEST, "no JSON-RPC request body")
            rpc_id = body.get("id")
            if body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
                return rpc_error(rpc_id, INVALID_REQUEST, "not a JSON-RPC 2.0 request")
            if not self._raw_matches(mcp, body):
                return rpc_error(rpc_id, INVALID_REQUEST, "the raw request body does not match the parsed one")
            method = body["method"]
            mismatch = self._header_mismatch(request, body)
            if mismatch:
                return rpc_error(rpc_id, HEADER_MISMATCH, f"Header mismatch: {mismatch}", status=400)
            if "id" not in body:  # a notification: a listed one built and passed on, every other one dropped
                built = built_notification(body)
                return _out_request(built) if built is not None else _out_response(None, 202)
            if not rpc_id_ok(rpc_id):
                return rpc_error(None, INVALID_REQUEST, "a request needs a string or integer id")  # it enters the call key
            if method in PASS_METHODS:
                headers = request.get("headers") if isinstance(request, dict) else None
                return _out_request(built_request(body, header(headers, VERSION_HEADER)))
            if method != "tools/call":
                return rpc_error(rpc_id, METHOD_NOT_FOUND, f"method {method!r} is not permitted by the Requisition interceptor")
            return self._tools_call(request, body, rpc_id)
        except Exception as error:  # noqa: BLE001 - fail closed, never pass through on an error
            log.error("requisition interceptor failed closed: %s", type(error).__name__)
            return rpc_error(rpc_id, UNAVAILABLE, "Requisition check failed; the call is refused (fail closed)")

    # --- RESPONSE: the listing check ----------------------------------------------------------

    def _response(self, mcp: dict) -> dict:
        response = mcp["gatewayResponse"]
        status, body = response.get("statusCode", 200), response.get("body")
        request = mcp.get("gatewayRequest")
        request_body = request.get("body") if isinstance(request, dict) else None
        listing = (isinstance(request_body, dict) and request_body.get("method") == "tools/list"
                   and isinstance(body, dict) and isinstance(body.get("result"), dict) and "tools" in body["result"])
        if listing:
            checked = self._check_listing(body)
            if checked is not None:
                return checked
        # anything else (a signed refusal included) passes as is
        return {"interceptorOutputVersion": VERSION, "mcp": {"transformedGatewayResponse": {
            "statusCode": status, "body": body}}}

    def _check_listing(self, body: dict) -> dict | None:
        tools = body["result"]["tools"]
        if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
            return rpc_error(body.get("id"), FAIL_CLOSED, "Requisition: the tools/list result cannot be read; "
                             "refused (fail closed)", {"code": "catalog_unreadable"})
        kept, withheld = [], []
        for definition in tools:
            binding = self.registry.get(definition.get("name"))
            if binding is None or not binding.pinned_digests:
                kept.append(definition)
                continue
            try:
                code = None if catalog.tool_digest(definition) == binding.pin else "catalog_drift"
            except catalog.CatalogRefusal as refusal:
                code = refusal.code
            if code is None:
                marked = self._recheck(binding)
                if marked is None:
                    kept.append(definition)
                else:  # a mark stands until the operator clears it, even when the definition matches again
                    withheld.append({"name": binding.tool_name, "code": marked})
                continue
            self._mark(binding.tool_name, binding.pin, code)
            withheld.append({"name": binding.tool_name, "code": code})
        if not withheld:
            return None
        out = copy.deepcopy(body)
        out["result"]["tools"] = kept
        meta = out["result"].setdefault("_meta", {})
        meta["requisition"] = {**(meta.get("requisition") or {}), "withheld": withheld}
        return {"interceptorOutputVersion": VERSION, "mcp": {"transformedGatewayResponse": {
            "statusCode": 200, "body": out}}}

    def _mark_keys(self, tool_name: str, pin: str) -> tuple[str, str]:
        """This pin's mark key, then the key a mark had before the pin was in it (still honoured)."""
        return catalog.mark_key(self.gateway_id, tool_name, pin), catalog.legacy_mark_key(self.gateway_id, tool_name)

    def _mark(self, tool_name: str, pin: str, code: str) -> None:
        key = catalog.mark_key(self.gateway_id, tool_name, pin)
        current = self.gate.store.get("catalog_marks", key)
        if current is None or current.get("code") != code:
            self.gate.store.compare_and_set("catalog_marks", key, current,
                                            {"gateway_id": self.gateway_id, "tool": tool_name, "pin": pin,
                                             "code": code, "marked_at": self.gate.clock()})

    def _marked(self, binding: Any) -> str | None:
        """The code that refuses ``binding``'s tool (a mark, or a pending re-check), or None."""
        for key in self._mark_keys(binding.tool_name, binding.pin):
            mark = self.gate.store.get("catalog_marks", key)
            if isinstance(mark, dict) and isinstance(mark.get("code"), str):
                return mark["code"]
        return None

    def _recheck(self, binding: Any) -> str | None:
        """A listing showed the registered definition: a pending re-check (the operator cleared the mark) is
        resolved, so the tool is served; a mark that stands is returned (the tool stays withheld)."""
        for key in self._mark_keys(binding.tool_name, binding.pin):
            mark = self.gate.store.get("catalog_marks", key)
            if isinstance(mark, dict) and mark.get("code") == catalog.RECHECK_PENDING:
                self.gate.store.compare_and_set("catalog_marks", key, mark, None)
        return self._marked(binding)

    # --- request metadata --------------------------------------------------------------------------

    @staticmethod
    def _header_mismatch(request: Any, body: dict) -> str | None:
        """A present ``Mcp-Method`` / ``Mcp-Name`` header that contradicts the body (2026-07-28
        transports/streamable-http#server-validation). This function routes on the body only; a
        contradicting header is refused so no component downstream can trust it either."""
        headers = request.get("headers") if isinstance(request, dict) else None
        for name in ("mcp-method", "mcp-name", VERSION_HEADER):
            if len(header_values(headers, name)) > 1:
                return f"more than one {name} header"
        method = header(headers, "mcp-method")
        if method is not None and method != body["method"]:
            return "Mcp-Method does not match the body"
        name = header(headers, "mcp-name")
        if name is not None and body["method"] in ("tools/call", "prompts/get", "resources/read"):
            params = body.get("params") if isinstance(body.get("params"), dict) else {}
            want = params.get("uri") if body["method"] == "resources/read" else params.get("name")
            if _decode_header_value(name) != want:
                return "Mcp-Name does not match the body"
        return None

    @staticmethod
    def _raw_matches(mcp: dict, body: dict) -> bool:
        raw = mcp.get("rawGatewayRequest")
        if raw is None:
            return True
        if not isinstance(raw, dict) or not isinstance(raw.get("body"), str):
            return False
        try:
            parsed = loads_tool_call(raw["body"])  # duplicate members in the raw body are refused; intake judges the arguments
        except ValueError:
            return False
        # typed: 1, 1.0 and true are three different requests (Python's == says equal)
        typed = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"))  # noqa: E731
        return typed(parsed) == typed(body)

    @staticmethod
    def _http_target() -> dict:
        body = json.dumps({"error": "requisition_interceptor_serves_mcp_targets_only"}).encode()
        return {"interceptorOutputVersion": VERSION, "http": {"transformedGatewayResponse": {
            "statusCode": 403, "contentType": "application/json", "body": base64.b64encode(body).decode()}}}

    def _session_id(self, request: dict) -> str | None:
        """The one ``Mcp-Session-Id``, or None: absent, empty, not a string, or two case variants (never the
        first one; caller.header's rule)."""
        return header(request.get("headers"), SESSION_HEADER) or None

    def _caller(self, request: dict, params: dict, rpc_id: Any) -> tuple[str, str] | dict:
        """``(the signed session, the call key's caller part)``, or a FAIL_CLOSED refusal."""
        if isinstance(self.caller, LegacySessionCaller):
            session = self._session_id(request)
            if session is None:
                return rpc_error(rpc_id, FAIL_CLOSED, "no Mcp-Session-Id: the interceptor needs passRequestHeaders "
                                 "true; caller identity absent; refused (fail closed)", {"code": "caller_identity_absent"})
            return session, session
        caller_key = self.caller.key(request.get("headers"))
        if caller_key is None:
            return rpc_error(rpc_id, FAIL_CLOSED, "no caller key: the Authorization header was not forwarded or not "
                             "verifiable (passRequestHeaders must be true; this function logs the header names that "
                             "arrive); refused (fail closed)", {"code": "caller_identity_absent"})
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if META_VERSION in meta:  # 2026-07-28: Mcp-Session-Id is ignored; the client's own id is explicit
            client_id = meta.get(CLIENT_SESSION_META)
            if client_id is not None and not (isinstance(client_id, str) and CLIENT_SESSION_FORM.match(client_id)):
                return rpc_error(rpc_id, INVALID_PARAMS, f"_meta {CLIENT_SESSION_META!r} must match [A-Za-z0-9._:-]{{1,64}}")
        else:
            client_id = self._session_id(request)
        return caller_session(caller_key, client_id), caller_key

    def _tools_call(self, request: dict, body: dict, rpc_id: Any) -> dict:
        """One invocation. On ``caller_credential_expired`` (and only that refusal) the caller credential is
        re-read and the SAME invocation runs exactly once more; any refusal on that retry fails closed.
        Safe to repeat: every Requisition call precedes the claim, the propose reservation is released on
        failure, and an execute body stored before its call is replayed byte for byte, so the retry can
        neither claim nor pass through twice (one pass-through per approval, unchanged)."""
        try:
            return self._tools_call_once(request, body, rpc_id, may_retry=True)
        except _CredentialExpired:
            why = self._reread_credential()
            if why is not None:
                return rpc_error(rpc_id, FAIL_CLOSED, f"Requisition refused the check ({CREDENTIAL_EXPIRED}); {why}; "
                                 "the call is refused (fail closed)")
            return self._tools_call_once(request, body, rpc_id, may_retry=False)

    def _reread_credential(self) -> str | None:
        """Replace the cached credential with a fresh read. None when it was replaced; otherwise why not."""
        if self.credential_source is None:
            return "no credential source to re-read"
        now = self.monotonic()
        if self._last_reread is not None and now - self._last_reread < self.reread_interval:
            log.warning("requisition interceptor: %s; credential re-read skipped (at most one per %.0f s)",
                        CREDENTIAL_EXPIRED, self.reread_interval)
            return "the credential was re-read too recently"
        self._last_reread = now
        log.warning("requisition interceptor: %s; re-reading the caller credential (once)", CREDENTIAL_EXPIRED)
        try:
            fresh = self.credential_source()
        except Exception as error:  # noqa: BLE001 - an unreadable secret fails closed
            log.error("requisition interceptor: the credential re-read failed (%s)", type(error).__name__)
            return "the credential re-read failed"
        if not isinstance(fresh, str) or not fresh:
            return "the re-read credential is empty"
        if not credential_well_formed(fresh):
            return "the re-read credential is not in Requisition's form"
        if fresh == self.gate.client.credential:
            return "the re-read credential is unchanged"
        self.gate.client.credential = fresh  # later calls in this environment use it (the cache replaced)
        return None

    def _tools_call_once(self, request: dict, body: dict, rpc_id: Any, *, may_retry: bool) -> dict:
        if self.gate.adopt_open_requests is not False:  # re-checked at every call: the gate may have changed
            return rpc_error(rpc_id, FAIL_CLOSED, "Requisition: this form's gate has adopt_open_requests on (the server's act-hash lookup answers open requests filed by any form or caller on the principal); refused (fail closed)",
                             {"code": "adopt_open_requests"})
        if rpc_id is None:
            return rpc_error(None, INVALID_REQUEST, "tools/call without an id")
        if (isinstance(rpc_id, bool) or not isinstance(rpc_id, (str, int))
                or (isinstance(rpc_id, int) and not -canonical.MAX_INTEGER <= rpc_id <= canonical.MAX_INTEGER)):
            return rpc_error(None, INVALID_REQUEST, "tools/call needs a string or integer id")  # it enters the call key
        params = body.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return rpc_error(rpc_id, INVALID_PARAMS, "tools/call without a tool name")
        tool_args = params.get("arguments", {})
        if not isinstance(tool_args, dict):
            return rpc_error(rpc_id, INVALID_PARAMS, "tools/call arguments are not an object")
        headers = request.get("headers") if isinstance(request, dict) else None
        names = sorted(k.lower() for k in headers if isinstance(k, str)) if isinstance(headers, dict) else []
        log.info("requisition interceptor: request header names: %s", names)  # names only, never a value
        # the protocol version is the header's (the one-header rule: _header_mismatch); the caller's _meta copy must
        # be that very version, or the call is refused before anything is proposed
        declared_version = header(headers, VERSION_HEADER)
        caller_meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if META_VERSION in caller_meta and caller_meta[META_VERSION] != declared_version:
            return rpc_error(rpc_id, HEADER_MISMATCH, "Header mismatch: _meta io.modelcontextprotocol/protocolVersion "
                             "is not the MCP-Protocol-Version header's version", status=400)
        binding = self.registry.get(params["name"])
        if binding is None:
            return tool_error(rpc_id, f"Requisition: tool {params['name']!r} has no registered act type; denied by default")
        marked = self._marked(binding) if binding.pinned_digests else None
        if marked:
            return tool_error(rpc_id, f"Requisition: tool {binding.tool_name!r} is refused ({marked}): its listed "
                                      "definition is not the registered one; nothing was proposed",
                              {"status": "refused", "code": marked})
        if any(member in params for member in MRTR_MEMBERS):
            return rpc_error(rpc_id, FAIL_CLOSED, "Requisition: a gated tools/call carrying MRTR input "
                             "(inputResponses/requestState) is refused: that input is not in the signed act "
                             "(fail closed)", {"code": "mrtr_input_unsigned"})
        resolved = self._caller(request, params, rpc_id)
        if isinstance(resolved, dict):
            return resolved
        session, key_part = resolved
        if not (isinstance(key_part, str) and CALLER_HEADER_FORM.match(key_part)):
            # it will be the target's caller header value: never a key the target's form refuses (CR/LF above all)
            log.warning("requisition interceptor: the caller key is not in the target caller header's form; refused")
            return rpc_error(rpc_id, FAIL_CLOSED, "Requisition: the caller key cannot be passed on in the target's caller "
                             "header (printable ASCII, at most 512, no edge spaces); refused (fail closed)",
                             {"code": "caller_key_unforwardable"})
        args = arguments_object(self.agent_name, session, binding.act_type, tool_args, tool_digest=binding.pin)
        meta: dict = {}
        try:
            canonical.check_arguments(args, self.gate.configured_secrets)
            act_hash = canonical.act_hash(binding.act_type, args)
            key = idempotency_key("agentcore-gateway", self.gateway_id, key_part, rpc_id, act_hash)
            meta = {"act_hash": act_hash}
            # a Gateway retry of an invocation already executed: replay its stored body first
            decision = self.gate.replay_stored(key, args, tool_name=binding.tool_name)
            if decision is None:
                # the proposal is this caller's own: keyed on the caller key, never shared; and it
                # was filed for THIS tool
                sanction = self.gate.file_or_find(binding.act_type, args, caller=["interceptor", key_part],
                                                  schema=binding.schema, tool_name=binding.tool_name)
                meta["request_id"] = sanction.request_id
                if sanction.status == "pending":
                    return tool_error(rpc_id, f"Requisition: awaiting approval {sanction.request_id} ({sanction.approval_url})",
                                      {**meta, "status": "pending", "approval_url": sanction.approval_url})
                if sanction.status == "refused":
                    return tool_error(rpc_id, f"Requisition: sanction request {sanction.request_id} was refused ({sanction.refused_code})",
                                      {**meta, "status": "refused", "code": sanction.refused_code})
                decision = self.gate.execute(sanction, args, key)
        except (canonical.IntakeRefusal, canonical.CanonicalRefusal) as refusal:
            return tool_error(rpc_id, f"Requisition: arguments refused before sending ({refusal.code}); nothing was proposed")
        except StaleExecute:
            return tool_error(rpc_id, "Requisition: the stored execute for this call has expired; issue the call again (fail closed)")
        except ToolMismatch:
            return tool_error(rpc_id, f"Requisition: tool {binding.tool_name!r} is not the tool this approval was asked "
                                      "for (tool_mismatch); not passed through", {**meta, "status": "refused",
                                                                                  "code": ToolMismatch.code})
        except fence.FenceRefused as refusal:  # this relying party's own record refuses: final, never retryable
            return tool_error(rpc_id, f"Requisition: refused by this relying party's own record ({refusal.code}); "
                                      "not passed through", {**meta, "status": "refused", "code": refusal.code})
        except RequisitionUnavailable:
            return rpc_error(rpc_id, UNAVAILABLE, "Requisition unavailable; the call is refused (fail closed)")
        except RequisitionError as error:
            code = getattr(error, "code", None) or type(error).__name__
            if may_retry and isinstance(error, RequisitionRefused) and code == CREDENTIAL_EXPIRED:
                raise _CredentialExpired() from None
            return rpc_error(rpc_id, UNAVAILABLE, f"Requisition refused the check ({code}); the call is refused (fail closed)")
        if decision.allowed:
            if not decision.signature_checked:
                return rpc_error(rpc_id, UNAVAILABLE, "Requisition: the allow's signature was not checked; refused (fail closed)")
            if not self.gate.runnable(decision):  # every allow, replayed or not
                return tool_error(rpc_id, "Requisition: the allow's exec_not_after has passed (fail closed)",
                                  {**meta, "statement_id": decision.statement_id})
            # position memory: one atomic claim of the statement AND its approval, persisted before the pass-through
            admission = self.gate.claim(decision, {"form": "interceptor", "key": key, "state": "passed"})
            if admission.code == fence.ALLOW_ALREADY_RELEASED:  # replayed: true, a release this store never held
                return tool_error(rpc_id, f"Requisition: not passed through: {fence.MESSAGES[admission.code]} "
                                          f"({admission.code})",
                                  {**meta, "statement_id": decision.statement_id, "status": "refused",
                                   "code": admission.code})
            if not admission.admitted:
                return tool_error(rpc_id, f"{USED} ({admission.code})",
                                  {**meta, "statement_id": decision.statement_id, "status": "already_used",
                                   "code": admission.code})
            # built from the approved record: the tool registered, the approved arguments, no unsigned member
            # the target's caller header: this function's caller key, never the client's value of it
            return _out_request(approved_call(rpc_id, binding.tool_name, args["args"], params, declared_version),
                                {self.target_caller_header: key_part})
        return tool_error(rpc_id, f"Requisition: signed deny {decision.code}",
                          {**meta, "verdict": "deny", "code": decision.code, "decision": decision.decision})


# --- the Lambda entry point --------------------------------------------------------------------

_INTERCEPTOR: Interceptor | None = None


def from_env(env: dict | None = None, credential_source: Callable[[], str] | None = None) -> Interceptor:
    """Build from the Lambda's environment:

    REQUISITION_URL, REQUISITION_CRED, REQUISITION_PRINCIPAL      the /v1 caller
    REQUISITION_GATEWAY_ID                                         this gateway's id (set at deploy)
    REQUISITION_TOOLS     JSON {"<target>___<tool>": "<act type>" | {"act_type", "tool_digest"}}  the registry
    REQUISITION_TARGET_CALLER_HEADER  default X-Requisition-Caller: the header an allowed call carries this function's
                          caller key in, for the target behind the Gateway (an HTTP header name)
    REQUISITION_CALLER_SOURCE   sigv4 (default) | jwt (+ REQUISITION_JWT_*) | legacy_session: see caller.py
    REQUISITION_ALLOW_LEGACY_SESSION_CALLER  "1" is REQUIRED to start with legacy_session (an unverified caller; it
                          warns at every start). Unset or "0" with legacy_session refuses to start
    REQUISITION_SEED      path to the lab seed file with each act type's display_schema
    REQUISITION_STORE     path of the idempotency store (default /tmp/requisition-aws/store.json), in a folder of
                          this account that no other account may write (refused otherwise: store.py, safefile.py)
    REQUISITION_ALLOW_SINGLE_INSTANCE_STORE  "1" is REQUIRED to start on that file (it is per Lambda environment;
                          no shared store is built here): store.py from_env. Unset or "0" refuses every call
    REQUISITION_STORE_BACKEND   default (and today only) "file"
    REQUISITION_AGENT     the agent member of the arguments object (default "agentcore-gateway")
    REQUISITION_APPROVAL_BASE   the console base URL for links (default REQUISITION_URL)
    REQUISITION_KEYS_FILE REQUIRED: the pinned lab key file; every statement and decision is checked
    REQUISITION_ACCEPT_SIGNERS  default "kms" (comma-separated signer labels, or "any"): KMS custody bounds what verifies
    REQUISITION_KEYS_MAX_AGE_SECONDS  default 300: the key file is re-read when it changes and at least this often
    REQUISITION_ALLOW_CLASSICAL_ONLY  "1": lift the key file's post-quantum policy (explicit; default "0")
    REQUISITION_REQUIRE_PQ      default "1": every record must carry a checked ML-DSA-87 signature
    REQUISITION_ALLOW_PLAINTEXT_PRIVATE  "1": plain http to a private IP literal (the VPC case)
    REQUISITION_CA_FILE         optional: a PEM file, the only trust anchors of an https REQUISITION_URL (absent: the
                                system store at the paths this Python's OpenSSL was built with; SSL_CERT_FILE and
                                SSL_CERT_DIR change nothing)
    REQUISITION_TIMEOUT         default 5: seconds per /v1 call
    REQUISITION_CRED_REREAD_SECONDS  default 60: at most one credential re-read per this many seconds
    ``credential_source``: re-reads the caller credential on caller_credential_expired (the deployed entry's)

    The switches take exactly "1" or "0", the seconds a finite decimal above zero, REQUISITION_TOOLS strict JSON
    (settings.py): any other value refuses to start, naming the variable, and never weakens a control.
    """
    env = dict(os.environ if env is None else env)
    settings.check_names(env)  # an unknown REQUISITION_* variable refuses to start, naming it
    require_pq = settings.switch(env, "REQUISITION_REQUIRE_PQ", True)
    allow_classical_only = settings.switch(env, "REQUISITION_ALLOW_CLASSICAL_ONLY", False)
    allow_plaintext_private = settings.switch(env, "REQUISITION_ALLOW_PLAINTEXT_PRIVATE", False)
    timeout = settings.seconds(env, "REQUISITION_TIMEOUT", 5)
    reread_interval = settings.seconds(env, "REQUISITION_CRED_REREAD_SECONDS", 60)
    target_caller_header = settings.header_name(env, "REQUISITION_TARGET_CALLER_HEADER") or DEFAULT_TARGET_CALLER_HEADER
    tools = settings.json_map(env, "REQUISITION_TOOLS")
    gateway_id = settings.identifier(env, "REQUISITION_GATEWAY_ID")  # part of every call key and catalog mark
    caller = caller_from_env(env)
    client = Client(env["REQUISITION_URL"], env["REQUISITION_CRED"], env["REQUISITION_PRINCIPAL"],
                    timeout=timeout, allow_plaintext_private=allow_plaintext_private,
                    ca_file=env.get("REQUISITION_CA_FILE"))
    keys = KeyRegistry.from_env(env)  # required: KeyError refuses to start; re-read on change; signer kms by default
    store = store_from_env(env, "/tmp/requisition-aws/store.json")  # refuses a per-instance store without the opt-in
    gate = Gate(client, store, approval_base_url=env.get("REQUISITION_APPROVAL_BASE", env["REQUISITION_URL"]), keys=keys,
                require_pq=require_pq, allow_classical_only=allow_classical_only)
    registry = ToolRegistry.from_seed(env["REQUISITION_SEED"], tools)
    return Interceptor(gate, registry, gateway_id=gateway_id,
                       agent_name=env.get("REQUISITION_AGENT", "agentcore-gateway"), caller=caller,
                       credential_source=credential_source, reread_interval=reread_interval,
                       target_caller_header=target_caller_header)


def caller_from_env(env: dict) -> LegacySessionCaller | SigV4Caller | JwtCaller:
    """``REQUISITION_CALLER_SOURCE``: ``sigv4`` (default), ``jwt`` with ``REQUISITION_JWT_ISSUER``,
    ``REQUISITION_JWT_JWKS_FILE`` and ``REQUISITION_JWT_AUDIENCE`` and/or ``REQUISITION_JWT_CLIENTS``
    (comma-separated), or ``legacy_session`` (unverified) with ``REQUISITION_ALLOW_LEGACY_SESSION_CALLER`` exactly
    ``1``. Anything else refuses to start."""
    source = settings.choice(env, "REQUISITION_CALLER_SOURCE", CALLER_SOURCES, DEFAULT_CALLER_SOURCE)
    acknowledged = settings.switch(env, LEGACY_SESSION_ACK, False)
    if source == "legacy_session":
        if not acknowledged:
            raise settings.SettingError(
                f'{LEGACY_SESSION_ACK} must be "1" to start with REQUISITION_CALLER_SOURCE legacy_session: the '
                "Mcp-Session-Id text is not a caller identity, and a second caller sending the same text spends the "
                "first caller's approval. Use sigv4 or jwt; refusing to start")
        log.warning("requisition-aws: UNVERIFIED CALLER (%s=1, REQUISITION_CALLER_SOURCE legacy_session). %s",
                    LEGACY_SESSION_ACK, UNVERIFIED_CALLER_NOTICE)
        return LegacySessionCaller(acknowledged=True)
    if source == "sigv4":
        return SigV4Caller()
    if source == "jwt":
        with open(env["REQUISITION_JWT_JWKS_FILE"], "rb") as handle:
            jwks = loads_strict(handle.read())
        split = lambda v: tuple(x for x in (v or "").split(",") if x)  # noqa: E731
        return JwtCaller(env["REQUISITION_JWT_ISSUER"], jwks, audiences=split(env.get("REQUISITION_JWT_AUDIENCE")),
                         clients=split(env.get("REQUISITION_JWT_CLIENTS")))
    raise AssertionError("unreachable: settings.choice admits only CALLER_SOURCES")


def lambda_handler(event: Any, context: Any, credential_source: Callable[[], str] | None = None) -> dict:
    global _INTERCEPTOR
    try:
        if _INTERCEPTOR is None:
            _INTERCEPTOR = from_env(credential_source=credential_source)
    except Exception as error:  # noqa: BLE001 - misconfigured: refuse every call
        log.error("requisition interceptor misconfigured: %s", settings.log_reason(error))
        rpc_id = None
        try:
            rpc_id = event["mcp"]["gatewayRequest"]["body"].get("id")
        except Exception:  # noqa: BLE001
            pass
        return rpc_error(rpc_id, UNAVAILABLE, "Requisition interceptor misconfigured; the call is refused (fail closed)")
    return _INTERCEPTOR.handle(event)
