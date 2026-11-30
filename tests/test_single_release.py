# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""One approval, one effect, whatever the number of instances.

Requisition answers an exact retry of an execute (the same nonce, the same body bytes) with the SAME signed
decision. Only two unsigned wrapper members of the answer tell the answers apart: ``release_id``, the
nonce claim (also the decision's signed ``subject_id``), and ``replayed``: ``false`` on the one answer that created
the claim, ``true`` on every later one. Its stated rule: a gate passes a call through only on ``replayed: false``.

The call key is a hash of (gateway or target id, caller, JSON-RPC id or tool-use id, act hash) and ``not_after`` has a
one-second grain, so two instances of one deployment that handle the same approved call in the same UTC second send
identical bytes. The second receives the stored allow. Its own store has never seen the statement, so the local
single-use claim admits it: before the fix the tool ran twice on one approval.

Here each "environment" is one instance with its OWN store (a Lambda environment, a Runtime microVM, an agent
host), all against one fake /v1 that answers as the real server does. The clock is fixed, so every call is in the
same second. Each test counts the effect itself: pass-throughs (interceptor), ledger lines (target), tool runs
(Strands hook).
"""

import base64
import copy
import hashlib
import json
import pathlib

import pytest

from requisition_aws import canonical
from requisition_aws import interceptor as icp
from requisition_aws import mcp_target
from requisition_aws.caller import caller_session
from requisition_aws.client import Client, RequisitionUnavailable
from requisition_aws.gate import Gate, arguments_object
from requisition_aws.interceptor import Interceptor
from requisition_aws.keys import KeyRegistry
from requisition_aws.mcp_target import Ledger, McpTarget, refund_tool
from requisition_aws.registry import ToolRegistry
from requisition_aws.settings import SettingError
from requisition_aws.store import Store, StoreError

from . import test_strands_hook as strands_tests
from .conftest import ACT_TYPE, TOOL, refund_args
from .fake_requisition import FakeRequisition
from .test_canonical import SEED_SCHEMA
from .test_interceptor import GATEWAY_TOOL, event
from .test_mcp_target import call as target_call
from .test_mcp_target import text as target_text

ROOT = pathlib.Path(__file__).resolve().parent.parent
OPT_IN = "REQUISITION_ALLOW_SINGLE_INSTANCE_STORE"
ALREADY_RELEASED = "allow_already_released"  # the refusal of an allow whose first release this store does not hold


@pytest.fixture
def server(clock):
    """The fake /v1 with the act-hash lookup (``newer_routes``): the route through which a second instance finds
    the request the first one filed."""
    fake = FakeRequisition(act_types={ACT_TYPE: canonical.ArgsSchema(SEED_SCHEMA)}, now=clock.now, newer_routes=True)
    fake.base_url = fake.start()
    yield fake
    fake.stop()


@pytest.fixture(autouse=True)
def _no_runs_left_over():
    strands_tests.RAN.clear()
    yield
    strands_tests.RAN.clear()


# --- one instance of each form, with its own store ------------------------------------------------------------


class Environment:
    """One instance: its own store file, its own gate, the same deployment (ids, caller, credential). With
    ``store_path`` it uses another instance's store file instead: two Store objects over one file under its lock,
    which is what a shared conditional-write backend gives every instance."""

    def __init__(self, fake, directory, clock, store_path=None):
        directory.mkdir(parents=True)
        self.directory = directory
        client = Client(fake.base_url, fake.credential, fake.principal, timeout=5)
        self.gate = Gate(client, Store(store_path or str(directory / "store.json"), clock=clock),
                         approval_base_url="http://127.0.0.1:4000", keys=KeyRegistry.from_bytes(client.keys(), accept_signers=None),
                         clock=clock)

    def holds_the_request_of(self, other):
        """No form adopts another instance's request through the server's act-hash lookup (``adopt_open_requests`` is
        off and no form takes it on). A second instance that holds the same request is one whose store holds the same
        proposal row (a copied or restored store): modelled here by copying the rows."""
        for key, row in other.gate.store._read()["proposals"].items():
            self.gate.store.create_if_absent("proposals", key, row)

    def read_the_sanction(self):
        """This instance reads the request (the proposal row its store holds: holds_the_request_of) and does nothing
        else yet: the window in which a cold instance saw "sanctioned, unspent" before any instance executed."""
        return self.gate.file_or_find(ACT_TYPE, self.arguments, caller=self.caller,
                                      schema=canonical.ArgsSchema(SEED_SCHEMA), tool_name=self.tool)


class InterceptorEnvironment(Environment):
    def __init__(self, fake, directory, clock, store_path=None):
        super().__init__(fake, directory, clock, store_path)
        registry = ToolRegistry()
        registry.register(GATEWAY_TOOL, ACT_TYPE, SEED_SCHEMA)
        self.form = Interceptor(self.gate, registry, gateway_id="gw-fixture-0001", agent_name="agentcore-gateway")
        self.event = event("request_tools_call_refund.json")
        session = self.event["mcp"]["gatewayRequest"]["headers"]["Mcp-Session-Id"]
        # the default caller source is sigv4: the signed session is the caller key's namespace of the client's id
        session = caller_session("sigv4:AKIAFIXTURENOTREAL01", session)
        self.arguments = arguments_object("agentcore-gateway", session, ACT_TYPE, refund_args())
        self.caller = ["interceptor", "sigv4:AKIAFIXTURENOTREAL01"]  # the form's proposal caller
        self.tool = GATEWAY_TOOL
        self.passed = 0

    def call(self):
        """The same invocation (same JSON-RPC id, same arguments). ``(acted, the refusal's text)``."""
        out = self.form.handle(copy.deepcopy(self.event))
        if "transformedGatewayRequest" in out["mcp"]:
            self.passed += 1
            return True, ""
        return False, json.dumps(out["mcp"]["transformedGatewayResponse"]["body"])

    def effects(self):
        return self.passed


class TargetEnvironment(Environment):
    def __init__(self, fake, directory, clock, store_path=None):
        super().__init__(fake, directory, clock, store_path)
        registry = ToolRegistry()
        registry.register(TOOL, ACT_TYPE, SEED_SCHEMA)
        self.ledger = Ledger(str(directory / "ledger.jsonl"))
        # one caller for the deployment (no caller header), acknowledged: this test is about the release, not the caller
        self.form = McpTarget(self.gate, registry, {TOOL: refund_tool(self.ledger)}, target_id="target-test",
                              agent_name="agentcore-gateway", session="sess-1", allow_legacy_session_caller=True)
        self.arguments = arguments_object("agentcore-gateway", "sess-1", ACT_TYPE, refund_args())
        self.caller = ["target-session", "sess-1"]
        self.tool = TOOL

    def call(self):
        before = len(self.ledger.entries())
        _, body = target_call(self.form, 7)
        return len(self.ledger.entries()) > before, target_text(body["result"]) + " " + json.dumps(body["result"].get("_meta"))

    def effects(self):
        return len(self.ledger.entries())


class StrandsEnvironment(Environment):
    """The hook in a real strands.Agent with the scripted model; every call is the SAME tool use (``tu-1``)."""

    def __init__(self, fake, directory, clock, store_path=None):
        super().__init__(fake, directory, clock, store_path)
        self.registry = ToolRegistry()
        self.registry.register(TOOL, ACT_TYPE, SEED_SCHEMA)
        self.arguments = arguments_object("refund-agent", "s-1", ACT_TYPE, refund_args())
        self.caller = ["strands", "refund-agent", "s-1"]
        self.tool = TOOL
        self.agent = self.result = None
        self.ran = 0

    def call(self):
        before = len(strands_tests.RAN)
        if self.result is not None and self.result.stop_reason == "interrupt":
            self.result = strands_tests.resume(self.agent, self.result)
        else:  # the same tool use again, in the same process (the same hook store)
            self.agent, _ = strands_tests.make_agent(
                self.gate, self.registry, [{"tool": TOOL, "input": refund_args(), "id": "tu-1"}, {"text": "done"}])
            self.result = self.agent("refund")
        acted = len(strands_tests.RAN) > before
        self.ran += len(strands_tests.RAN) - before
        if self.result.stop_reason == "interrupt":
            return acted, "interrupt: awaiting approval"
        return acted, str(strands_tests.tool_results(self.agent)[-1])

    def effects(self):
        return self.ran


FORMS = {"interceptor": InterceptorEnvironment, "target": TargetEnvironment, "strands": StrandsEnvironment}


@pytest.fixture(params=sorted(FORMS))
def environment(request, server, tmp_path, clock):
    """``environment(n)``: instance ``n`` of the form under test, each with its own directory and store;
    ``environment(n, store_of=m)``: instance ``n`` shares instance ``m``'s store (a shared backend)."""
    made = {}

    def make(n, store_of=None):
        if n not in made:
            path = made[store_of].gate.store.path if store_of is not None else None
            made[n] = FORMS[request.param](server, tmp_path / f"env{n}", clock, path)
        return made[n]

    return make


def approve_the_one_request(server):
    (request_id,) = server.requests
    server.approve(request_id)
    return request_id


# --- the finding: two instances, separate stores, one approval ------------------------------------------------


@pytest.mark.parametrize("order", ["warm", "cold"])
def test_two_environments_with_separate_stores_act_once_on_one_approval(environment, server, order):
    """warm: both instances saw the call before it was approved (the second holds the first one's request: a copied
    store, ``holds_the_request_of``). cold: the second first sees it after approval, and read the sanction before
    the first executed. Then the approved call is delivered to both in the same second."""
    env1, env2 = environment(1), environment(2)
    assert env1.call()[0] is False  # pending: nothing runs
    env2.holds_the_request_of(env1)
    if order == "warm":
        assert env2.call()[0] is False
        assert len(server.requests) == 1  # the second instance holds the first one's request, it filed none
    approve_the_one_request(server)
    if order == "cold":
        assert env2.read_the_sanction().status == "sanctioned"

    acted1, _ = env1.call()
    acted2, refusal = env2.call()

    assert len(server.spent) == 1 and len(server.claims) == 1  # the server: one statement spent, one nonce claim
    assert acted1 is True, "the instance that received the first release must act"
    assert acted2 is False, (
        "one approval, two effects: the second instance acted on the replayed allow (its store never saw the "
        "statement, and it did not read `replayed`)")
    assert env1.effects() + env2.effects() == 1
    assert ALREADY_RELEASED in refusal, refusal  # refused, and it says why
    # and it stays refused there: a third delivery to the second instance does not act either
    acted, refusal = env2.call()
    assert acted is False and env1.effects() + env2.effects() == 1


# --- controls: the legitimate cases still work, exactly once --------------------------------------------------


def test_a_single_environment_acts_once_and_a_retry_never_acts_again(environment, server):
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    assert env.call()[0] is True
    for _ in range(2):  # the same invocation again: never a second effect
        env.call()
    assert env.effects() == 1 and len(server.spent) == 1


def test_a_retry_in_the_same_instance_after_a_crash_before_the_effect_acts_exactly_once(environment, server, monkeypatch):
    """The instance received the first release (``replayed: false``) and failed before its claim, so before the
    effect. The retry in the SAME instance is answered ``replayed: true``; its own store holds that release, so it
    acts: once."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    claim = env.gate.claim
    crashes = []

    def crash_once(decision, info):
        if not crashes:
            crashes.append(decision)
            raise RuntimeError("the process failed between the answer and the claim")
        return claim(decision, info)

    monkeypatch.setattr(env.gate, "claim", crash_once)
    acted, refusal = env.call()
    assert acted is False and len(crashes) == 1 and env.effects() == 0, refusal
    assert len(server.spent) == 1  # the server did release the allow
    acted, refusal = env.call()  # the retry: replayed: true, a release this store holds
    assert acted is True, refusal
    env.call()
    assert env.effects() == 1


def test_a_retry_whose_first_request_never_reached_the_server_acts_once(environment, server, monkeypatch):
    """The first execute was lost on the way out (nothing committed): the retry creates the claim and is the first
    release."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    execute = env.gate.client.execute
    lost = []

    def lose_the_request_once(body):
        if not lost:
            lost.append(body)
            raise RequisitionUnavailable("connection refused")
        return execute(body)

    monkeypatch.setattr(env.gate.client, "execute", lose_the_request_once)
    assert env.call()[0] is False and len(server.spent) == 0
    acted, refusal = env.call()
    assert acted is True, refusal
    assert env.effects() == 1 and len(server.spent) == 1


# --- a local failure after the first answer arrived does not use the approval up ------------------------------


def _is_decision(envelope):
    return json.loads(envelope["signed_payload"]).get("receipt_type") == "requisition.lab.decision.v0"


def _fail_once_on_the_decision(monkeypatch, owner, name, error):
    """``owner.name(envelope, ...)`` raises ``error`` the first time it is given a decision, then works."""
    original, failed = getattr(owner, name), []

    def failing(envelope, *args, **kwargs):
        if _is_decision(envelope) and not failed:
            failed.append(envelope)
            raise error
        return original(envelope, *args, **kwargs)

    monkeypatch.setattr(owner, name, failing)
    return failed


@pytest.mark.parametrize("where", ["the key file read fails once", "the position memory write fails once"])
def test_a_local_failure_on_the_first_answer_then_a_retry_acts_exactly_once(environment, server, monkeypatch, where):
    """The server released the allow (``replayed: false``) and the answer ARRIVED, but a local step failed before
    the decision was fully checked: reading the pinned key file, or writing the position memory. The release was
    this instance's; its retry (answered ``replayed: true``) acts, once the decision verifies."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    if where.startswith("the key file"):
        failed = _fail_once_on_the_decision(monkeypatch, env.gate.keys, "check", OSError("EIO reading the key file"))
    else:
        failed = _fail_once_on_the_decision(monkeypatch, env.gate.store, "admit", StoreError("ENOSPC"))
    acted, refusal = env.call()
    assert acted is False and len(failed) == 1 and env.effects() == 0, refusal
    assert len(server.spent) == 1  # the server did release the allow, to this instance
    acted, refusal = env.call()  # the retry: replayed: true, the release this store recorded on arrival
    assert acted is True, f"the approval was used up by a local failure: {refusal}"
    env.call()
    assert env.effects() == 1


def test_a_local_failure_in_one_instance_does_not_let_another_act(environment, server, monkeypatch):
    """The first release went to instance 1, whose key file read failed. Instance 2 is answered ``replayed: true``
    and holds nothing: refused. Instance 1's retry acts. One effect."""
    env1, env2 = environment(1), environment(2)
    assert env1.call()[0] is False
    env2.holds_the_request_of(env1)
    assert env2.call()[0] is False
    approve_the_one_request(server)
    _fail_once_on_the_decision(monkeypatch, env1.gate.keys, "check", OSError("EIO reading the key file"))
    assert env1.call()[0] is False
    acted, refusal = env2.call()
    assert acted is False and ALREADY_RELEASED in refusal, refusal
    assert env1.call()[0] is True
    assert env2.call()[0] is False
    assert env1.effects() + env2.effects() == 1


# --- an answer that does not verify gives nothing to a later genuine replay ------------------------------------


def _forged_first_answer(answer, release_id=None):
    """An answer altered on the way: another signed payload for the same nonce claim (every member the adapter
    compares with what it sent is kept), a signature that is not the lab key's, and ``replayed: false``. With
    ``release_id`` the payload names that nonce claim instead (its ``subject_id``), and the answer's
    ``release_id`` says the same."""
    signed = json.loads(answer["decision"]["signed_payload"])
    signed["metadata"]["note"] = "not what the lab key signed"
    if release_id is not None:
        signed["subject_id"] = release_id
    payload = canonical.encode(signed).decode()
    forged = {"signature": base64.b64encode(b"\x00" * 64).decode(), "key_id": answer["decision"]["key_id"],
              "signed_payload": payload, "receipt_hash": hashlib.sha256(payload.encode()).hexdigest()}
    return {**answer, "decision": forged, "receipt_hash": forged["receipt_hash"], "replayed": False,
            "release_id": signed["subject_id"]}


def _releases(env):
    """The releases this instance's store file holds."""
    return json.loads(pathlib.Path(env.gate.store.path).read_bytes() or b"{}").get("releases", {})


def test_a_forged_first_answer_plants_no_release_for_a_genuine_replay(environment, server):
    """The first answer is replaced by a forgery that names the right nonce claim and says ``replayed: false``. It
    does not verify: refused. The genuine answer that follows is a replay (``replayed: true``): the forgery left
    nothing it can ride on, because a release counts only for the receipt hash that was later verified."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    server.response_tamper = _forged_first_answer
    acted, refusal = env.call()
    assert acted is False and "release_" not in refusal, refusal  # refused for its signature, not for its release
    server.response_tamper = None
    for _ in range(2):
        acted, refusal = env.call()
        assert acted is False and ALREADY_RELEASED in refusal, refusal
    assert env.effects() == 0


def test_a_forged_first_answer_to_a_second_instance_does_not_let_it_act(environment, server):
    env1, env2 = environment(1), environment(2)
    assert env1.call()[0] is False
    env2.holds_the_request_of(env1)
    assert env2.call()[0] is False
    approve_the_one_request(server)
    assert env1.call()[0] is True  # the genuine first release
    server.response_tamper = _forged_first_answer
    acted, refusal = env2.call()
    assert acted is False and "release_" not in refusal, refusal
    server.response_tamper = None
    acted, refusal = env2.call()
    assert acted is False and ALREADY_RELEASED in refusal, refusal
    assert env1.effects() + env2.effects() == 1


# --- what an answer whose signature is not checked yet may write ------------------------------------------------
#
# The release is written before the signature check, from bytes nobody has authenticated yet. So the release_id
# must be one Requisition could have issued (its nonce claims are lower-case UUIDs) before anything is written, and
# the client reads no answer past a bound far above the largest legitimate one.


def test_forged_answers_naming_releases_requisition_never_issues_write_nothing(environment, server):
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    names = [f"attacker-chosen-{n}" for n in range(25)] + ["A" * 4096, OTHER_RELEASE.upper(), "{" + OTHER_RELEASE + "}"]
    for name in names:
        server.response_tamper = lambda answer, name=name: _forged_first_answer(answer, name)
        acted, refusal = env.call()
        assert acted is False
        assert _releases(env) == {}, f"a forged answer naming {name[:40]!r} wrote a release"
        assert "release_unstated" in refusal, refusal  # refused for its release_id, before any write
    assert env.effects() == 0


def test_a_forged_answer_with_an_8_mib_release_id_does_not_grow_the_store(environment, server):
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    before = pathlib.Path(env.gate.store.path).stat().st_size
    server.response_tamper = lambda answer: _forged_first_answer(answer, "A" * (8 * 1024 * 1024))
    acted, refusal = env.call()
    assert acted is False and env.effects() == 0
    after = pathlib.Path(env.gate.store.path).stat().st_size
    assert after < before + 64 * 1024, f"the store grew from {before} to {after} bytes on one forged answer"
    assert _releases(env) == {}


@pytest.mark.parametrize("padding, acts", [(64 * 1024, True), (2 * 1024 * 1024, False)], ids=["64 KiB", "2 MiB"])
def test_an_answer_past_the_read_bound_is_refused_unread(environment, server, padding, acts):
    """The genuine allow with an unsigned member that pads it. 64 KiB (four times the largest legitimate answer
    measured, an ML-DSA-87 signed one) is read and acted on; 2 MiB is past the bound: the client stops reading,
    nothing runs and nothing of it is stored."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    server.response_tamper = lambda answer: {**answer, "padding": "A" * padding}
    acted, refusal = env.call()
    assert acted is acts, refusal[:200]
    assert env.effects() == (1 if acts else 0)
    if not acts:
        assert pathlib.Path(env.gate.store.path).stat().st_size < 256 * 1024


# --- one store shared by every instance (the backend seam) ------------------------------------------------------


@pytest.mark.parametrize("order", ["warm", "cold"])
def test_two_environments_on_one_shared_store_act_once_on_one_approval(environment, server, order):
    """The honest case with a shared store: one release, one claim, one effect."""
    env1 = environment(1)
    env2 = environment(2, store_of=1)
    assert env1.call()[0] is False
    if order == "warm":
        assert env2.call()[0] is False
    approve_the_one_request(server)
    if order == "cold":
        assert env2.read_the_sanction().status == "sanctioned"
    assert env1.call()[0] is True
    assert env2.call()[0] is False
    assert env1.call()[0] is False and env2.call()[0] is False
    assert env1.effects() + env2.effects() == 1 and len(server.spent) == 1


@pytest.mark.parametrize("form", ["interceptor", "target"])
def test_a_forged_answer_to_one_instance_does_not_refuse_anothers_genuine_first_answer(server, tmp_path, clock, form):
    """A shared store. Instance 1's genuine first answer (``replayed: false``) is in flight when instance 2, asking
    for the same call, is answered: ITS answer (``replayed: true``) is altered on its path into a payload of the
    attacker's naming the genuine nonce claim, with ``replayed: false``. It does not verify. Then instance 1 reads
    its own, untouched, genuine first answer: it acts, once. (A release counts per (release_id, payload): the
    forged payload's release is not the genuine one's and does not stand in its way.) The Strands form is left out
    here only because its agent loop cannot be entered from inside another's tool call; the check is the gate's,
    the same for all three forms."""
    env1 = FORMS[form](server, tmp_path / "env1", clock)
    env2 = FORMS[form](server, tmp_path / "env2", clock, env1.gate.store.path)
    assert env1.call()[0] is False and env2.call()[0] is False
    approve_the_one_request(server)
    real, side = env1.gate.client.execute, []

    def execute(body):
        answer = real(body)  # the genuine first answer to instance 1 ...
        if not side:  # ... still in flight when instance 2 is answered, its answer altered on its path
            server.response_tamper = _forged_first_answer
            side.append(env2.call())
            server.response_tamper = None
        return answer

    env1.gate.client.execute = execute
    acted, refusal = env1.call()
    assert side[0][0] is False, side[0][1]
    assert acted is True, f"a forged answer to another instance refused this one's genuine first answer: {refusal}"
    assert env1.call()[0] is False and env2.call()[0] is False
    assert env1.effects() + env2.effects() == 1 and len(server.spent) == 1


# --- the limit, pinned: whoever can alter an answer can say `replayed: false` (TLS stands against it) -----------


def _flip(answer):
    return {**answer, "replayed": False}


def _flip_and_garble(answer):
    decision = {**answer["decision"], "signature": base64.b64encode(b"\x01" * 64).decode()}
    return {**answer, "decision": decision, "replayed": False}


@pytest.mark.parametrize("store", ["per instance", "shared"])
@pytest.mark.parametrize("tamper", ["replayed turned false", "replayed turned false and the signature garbled"])
def test_an_altered_genuine_retry_answer_is_the_limit_tls_covers(environment, server, store, tamper):
    """NOT a guarantee: the documented limit. Instance 1 acts on the genuine first release. Instance 2's genuine
    answer (``replayed: true``) is altered on its path. Turning ``replayed`` to ``false`` makes it act at once.
    Garbling the signature as well gets that answer refused, but its signed payload is the genuine one, so its
    release IS the genuine release, and instance 2's next untouched retry acts. Per-instance stores: two effects on
    one approval either way (the same attacker, one who can alter answer bytes; TLS to Requisition is what stands
    against them). A shared store: the single-use claim stops the second effect."""
    env1 = environment(1)
    env2 = environment(2, store_of=1 if store == "shared" else None)
    assert env1.call()[0] is False
    env2.holds_the_request_of(env1)
    assert env2.call()[0] is False
    approve_the_one_request(server)
    assert env1.call()[0] is True
    server.response_tamper = _flip if tamper == "replayed turned false" else _flip_and_garble
    altered, _ = env2.call()
    server.response_tamper = None
    untouched, _ = env2.call()
    if store == "shared":
        assert (altered, untouched) == (False, False)
        assert env1.effects() + env2.effects() == 1
    else:
        assert (altered, untouched) == ((True, False) if tamper == "replayed turned false" else (False, True))
        assert env1.effects() + env2.effects() == 2
    assert len(server.spent) == 1


# --- the consequence, stated: a first release nobody holds is not acted on ------------------------------------


def test_a_first_answer_lost_in_transit_is_refused_on_the_retry(environment, server, monkeypatch):
    """The server released the allow (``replayed: false``) but the answer never arrived. The retry is answered
    ``replayed: true``. This instance cannot tell that case from "another instance received the first release",
    so it does not act (fail closed): the approval is used up and a new call needs a new approval."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    execute = env.gate.client.execute
    lost = []

    def lose_the_answer_once(body):
        answer = execute(body)
        if not lost:
            lost.append(answer)
            raise RequisitionUnavailable("timed out reading the answer")
        return answer

    monkeypatch.setattr(env.gate.client, "execute", lose_the_answer_once)
    assert env.call()[0] is False
    assert lost[0]["verdict"] == "allow" and lost[0]["replayed"] is False  # the first release, never received
    acted, refusal = env.call()
    assert acted is False and env.effects() == 0
    assert ALREADY_RELEASED in refusal, refusal


# --- an allow that does not say `replayed: false` and name its release is never a pass ------------------------

OTHER_RELEASE = "00000000-0000-4000-8000-00000000beef"
NOT_FALSE = {
    "replayed absent": lambda r: {k: v for k, v in r.items() if k != "replayed"},
    'replayed "false"': lambda r: {**r, "replayed": "false"},
    "replayed 0": lambda r: {**r, "replayed": 0},
    "replayed null": lambda r: {**r, "replayed": None},
    "replayed []": lambda r: {**r, "replayed": []},
    "release_id absent": lambda r: {k: v for k, v in r.items() if k != "release_id"},
    "release_id null": lambda r: {**r, "release_id": None},
    "release_id empty": lambda r: {**r, "release_id": ""},
    "release_id a number": lambda r: {**r, "release_id": 7},
}


@pytest.mark.parametrize("case", sorted(NOT_FALSE))
def test_an_allow_that_does_not_state_its_release_is_refused(environment, server, case):
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    server.response_tamper = NOT_FALSE[case]
    acted, refusal = env.call()
    assert acted is False and env.effects() == 0, f"acted on an allow with {case}"
    assert "release_unstated" in refusal, refusal
    assert len(server.spent) == 1  # the server allowed; the refusal is this adapter's own


def test_a_release_id_that_is_not_the_signed_nonce_claim_is_refused(environment, server):
    """``release_id`` is checked against the decision's signed ``subject_id`` (the nonce claim the lab key signed),
    so a release is keyed on signed bytes, not on the wrapper's word."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    server.response_tamper = lambda r: {**r, "release_id": OTHER_RELEASE}
    acted, refusal = env.call()
    assert acted is False and env.effects() == 0
    assert "release_mismatch" in refusal, refusal


def test_replayed_true_on_the_very_first_answer_is_refused(environment, server):
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    server.response_tamper = lambda r: {**r, "replayed": True}
    acted, refusal = env.call()
    assert acted is False and env.effects() == 0
    assert ALREADY_RELEASED in refusal, refusal


def test_a_signed_deny_and_its_replay_are_still_reported_as_the_signed_deny(environment, server):
    """The release rule is about allows. A deny runs nothing; first or replayed, it is reported as what it is."""
    env = environment(1)
    assert env.call()[0] is False
    approve_the_one_request(server)
    server.force_deny = "authority_freeze"
    for _ in range(2):
        acted, refusal = env.call()
        assert acted is False and "authority_freeze" in refusal, refusal
    assert env.effects() == 0 and len(server.spent) == 0


# --- the fake answers as Requisition does (its execute API's release members, for an allow and for a deny) -----


@pytest.mark.parametrize("deny", [None, "authority_freeze"])
def test_the_fake_releases_as_requisition_does(server, tmp_path, clock, deny):
    env = InterceptorEnvironment(server, tmp_path / "env", clock)
    sanction = env.read_the_sanction()
    server.approve(sanction.request_id)
    sanction = env.gate.read(sanction, env.arguments)
    server.force_deny = deny
    not_after = "2026-11-09T12:02:00Z"
    body = env.gate.client.execute_body(ACT_TYPE, env.arguments, sanction.statement_id, "nonce-1", not_after)
    first, retry = env.gate.client.execute(body), env.gate.client.execute(body)
    assert first["verdict"] == ("deny" if deny else "allow")
    assert (first["replayed"], retry["replayed"]) == (False, True)
    assert first["release_id"] == retry["release_id"]
    assert first["decision"] == retry["decision"]  # the same signed bytes on every answer
    signed = json.loads(first["decision"]["signed_payload"])
    assert signed["subject_type"] == "requisition.lab.nonce_claim" and signed["subject_id"] == first["release_id"]
    assert "replayed" not in signed and "replayed" not in signed["metadata"]  # unsigned wrapper members
    other = env.gate.client.execute_body(ACT_TYPE, env.arguments, sanction.statement_id, "nonce-2", not_after)
    assert env.gate.client.execute(other)["release_id"] != first["release_id"]  # another claim, another release


# --- deployed forms: no silent per-instance store -------------------------------------------------------------


def _files(server, tmp_path):
    seed = tmp_path / "seed.json"
    seed.write_text(json.dumps({"schema": "requisition.lab.seed.v1", "act_types": [
        {"registration": {"name": ACT_TYPE, "act_hash_derivation": "args_sha384", "display_schema": SEED_SCHEMA}}]}))
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps(server.registry))
    return {"REQUISITION_URL": server.base_url, "REQUISITION_CRED": server.credential,
            "REQUISITION_PRINCIPAL": server.principal, "REQUISITION_SEED": str(seed),
            "REQUISITION_STORE": str(tmp_path / "store.json"), "REQUISITION_KEYS_FILE": str(keys),
            "REQUISITION_REQUIRE_PQ": "0"}


def interceptor_env(server, tmp_path, **over):
    return {**_files(server, tmp_path), "REQUISITION_GATEWAY_ID": "gw-1",
            "REQUISITION_TOOLS": json.dumps({GATEWAY_TOOL: ACT_TYPE}), **over}


def target_env(server, tmp_path, **over):
    return {**_files(server, tmp_path), "REQUISITION_LEDGER": str(tmp_path / "ledger.jsonl"),
            "REQUISITION_CALLER_HEADER": "X-Requisition-Caller", **over}  # required to start


ENTRIES = {"interceptor": (interceptor_env, icp.from_env), "target": (target_env, mcp_target.from_env)}


@pytest.mark.parametrize("entry", sorted(ENTRIES))
@pytest.mark.parametrize("value", [None, "0"])
def test_an_entry_point_refuses_to_start_on_a_per_instance_store_without_the_opt_in(server, tmp_path, entry, value):
    make, build = ENTRIES[entry]
    env = make(server, tmp_path, **({} if value is None else {OPT_IN: value}))
    with pytest.raises(SettingError) as refusal:
        build(env)
    assert str(refusal.value).startswith(OPT_IN + " "), refusal.value  # it names the variable to set
    assert not (tmp_path / "store.json").exists()


@pytest.mark.parametrize("entry", sorted(ENTRIES))
def test_a_refused_start_builds_no_store_and_creates_no_directory(server, tmp_path, entry):
    make, build = ENTRIES[entry]
    with pytest.raises(SettingError):
        build(make(server, tmp_path, REQUISITION_STORE=str(tmp_path / "not-made" / "store.json")))
    assert not (tmp_path / "not-made").exists()


@pytest.mark.parametrize("entry", sorted(ENTRIES))
@pytest.mark.parametrize("value", ["true", "yes", " 1", "", "2", "on"])
def test_the_opt_in_takes_exactly_1(server, tmp_path, entry, value):
    make, build = ENTRIES[entry]
    with pytest.raises(SettingError) as refusal:
        build(make(server, tmp_path, **{OPT_IN: value}))
    assert str(refusal.value).startswith(OPT_IN + " ")


@pytest.mark.parametrize("entry", sorted(ENTRIES))
def test_with_the_opt_in_the_entry_point_starts_and_says_so_loudly(server, tmp_path, entry, caplog):
    make, build = ENTRIES[entry]
    with caplog.at_level("WARNING"):
        built = build(make(server, tmp_path, **{OPT_IN: "1"}))
    form = built if entry == "interceptor" else built[0]
    assert form.gate.store.shared is False
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("SINGLE-INSTANCE STORE" in m and OPT_IN in m for m in warnings), warnings


@pytest.mark.parametrize("entry", sorted(ENTRIES))
def test_a_shared_store_backend_starts_without_the_opt_in(server, tmp_path, entry, monkeypatch):
    """The seam: a backend that declares itself shared (every conditional write atomic across instances) is chosen
    by REQUISITION_STORE_BACKEND and needs no opt-in. None is built in this package; this one is a test stand-in."""
    from requisition_aws import store as store_module

    class SharedStandIn(Store):
        shared = True

    def backend(env, default_path):
        return SharedStandIn(env.get("REQUISITION_STORE", default_path))

    backend.shared = True  # what the backend says of itself BEFORE anything is built
    monkeypatch.setitem(store_module.BACKENDS, "test-shared", backend)
    make, build = ENTRIES[entry]
    built = build(make(server, tmp_path, REQUISITION_STORE_BACKEND="test-shared"))
    form = built if entry == "interceptor" else built[0]
    assert form.gate.store.shared is True


@pytest.mark.parametrize("entry", sorted(ENTRIES))
def test_a_backend_that_says_shared_but_builds_a_store_that_is_not_refuses_to_start(server, tmp_path, entry, monkeypatch):
    from requisition_aws import store as store_module

    def backend(env, default_path):
        return Store(env.get("REQUISITION_STORE", default_path))  # one local file, whatever the backend says

    backend.shared = True
    monkeypatch.setitem(store_module.BACKENDS, "test-mislabelled", backend)
    make, build = ENTRIES[entry]
    with pytest.raises(SettingError) as refusal:
        build(make(server, tmp_path, REQUISITION_STORE_BACKEND="test-mislabelled"))
    assert str(refusal.value).startswith("REQUISITION_STORE_BACKEND ")


@pytest.mark.parametrize("entry", sorted(ENTRIES))
def test_an_unknown_store_backend_refuses_to_start(server, tmp_path, entry):
    make, build = ENTRIES[entry]
    with pytest.raises(SettingError) as refusal:
        build(make(server, tmp_path, REQUISITION_STORE_BACKEND="dynamodb", **{OPT_IN: "1"}))
    assert str(refusal.value).startswith("REQUISITION_STORE_BACKEND ")


def test_the_lambda_handler_refuses_every_call_without_a_store_decision(server, tmp_path, monkeypatch):
    from .test_interceptor import body_of

    for k, v in interceptor_env(server, tmp_path).items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv(OPT_IN, raising=False)
    monkeypatch.delenv("REQUISITION_STORE_BACKEND", raising=False)
    monkeypatch.setattr(icp, "_INTERCEPTOR", None)
    body = body_of(icp.lambda_handler(event("request_tools_call_refund.json"), None))
    assert "error" in body and body["error"]["code"] == icp.FAIL_CLOSED, body
    assert "misconfigured" in body["error"]["message"] and server.requests == {}


def test_the_container_image_does_not_opt_in_for_the_operator():
    """The image must not carry the single-instance opt-in: whoever deploys it sets it, knowingly, or it does not
    start."""
    lines = (ROOT / "deploy" / "target" / "Dockerfile").read_text().splitlines()
    assert [line for line in lines if OPT_IN in line and not line.lstrip().startswith("#")] == []
    assert any(OPT_IN in line for line in lines), "the Dockerfile's comments must name the opt-in"


# --- the Strands hook has no entry point: it says what its store is ---------------------------------------------


def test_the_strands_hook_warns_when_its_store_is_not_shared(server, tmp_path, clock, caplog):
    env = StrandsEnvironment(server, tmp_path / "env", clock)
    with caplog.at_level("WARNING"):
        strands_tests.make_agent(env.gate, env.registry, [{"text": "done"}])
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("SINGLE-INSTANCE STORE" in m for m in warnings), warnings


def test_the_strands_hook_does_not_warn_on_a_shared_store(server, tmp_path, clock, caplog, monkeypatch):
    env = StrandsEnvironment(server, tmp_path / "env", clock)
    monkeypatch.setattr(env.gate.store, "shared", True, raising=False)
    with caplog.at_level("WARNING"):
        strands_tests.make_agent(env.gate, env.registry, [{"text": "done"}])
    assert not [r for r in caplog.records if "SINGLE-INSTANCE STORE" in r.getMessage()]
